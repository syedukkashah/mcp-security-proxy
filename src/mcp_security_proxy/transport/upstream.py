"""The upstream leg: one ``ClientSession`` to the proxied MCP server (ADR-0006 §2, §3, §6).

``Upstream.run`` is a background task. It connects, negotiates **handshake first**
(``initialize()``) and retries once with ``discover()`` only if the upstream answered
``initialize`` with an MCP error (``mcp/client/session.py:651-673``, ``757-793``). On a
2026-07-28 upstream it then holds one ``subscriptions/listen`` stream for tool-list changes
(``mcp/client/subscriptions.py:201-282``); its events are also teed to ``message_handler``
(``mcp/client/session.py:1407-1491``), which is where they are forwarded, in both eras.

Failure model:

* ``run`` never raises an ``Exception``: a background failure must not cancel the client-facing
  server before pending responses are written (S4 Q7). It records the failure instead.
* The upstream is **gone** once its connection reached EOF, its session ended, its start failed,
  or the startup deadline passed. A gone upstream never comes back (degraded serving).
* A single request can also fail while the upstream stays alive (an error response, a result
  that fails the SDK's output-schema validation, an ``InputRequiredResult``, an exceeded listing
  bound). Callers see ``UpstreamError`` in both cases; it carries no upstream text.

Exceptions are logged by type only: their messages can echo upstream content.
"""

from __future__ import annotations

import logging
import os
import sys
from collections.abc import Awaitable, Callable, Sequence
from contextlib import AbstractAsyncContextManager
from types import TracebackType
from typing import Any

import anyio
import anyio.abc
import mcp_types as types
from mcp.client.session import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client
from mcp.client.subscriptions import listen
from mcp.shared._stream_protocols import ReadStream, WriteStream
from mcp.shared.exceptions import MCPError
from mcp.shared.message import SessionMessage
from mcp_types import CONNECTION_CLOSED, INTERNAL_ERROR, ErrorData, JSONRPCError, JSONRPCResponse
from mcp_types.version import MODERN_PROTOCOL_VERSIONS
from pydantic import ValidationError

from mcp_security_proxy.core import DEFAULT_MAX_RESULT_BYTES

__all__ = [
    "MAX_TOOLS",
    "MAX_TOOL_PAGES",
    "STARTUP_TIMEOUT_SECONDS",
    "Connector",
    "Upstream",
    "UpstreamError",
    "stdio_connector",
]

logger = logging.getLogger(__name__)

STARTUP_TIMEOUT_SECONDS = 30.0
MAX_TOOL_PAGES = 50
MAX_TOOLS = 1000

StreamPair = tuple[ReadStream[SessionMessage | Exception], WriteStream[SessionMessage]]
Connector = Callable[[], AbstractAsyncContextManager[StreamPair]]
"""Opens the upstream's stream pair: ``stdio_client`` in production, memory streams in tests."""


class UpstreamError(Exception):
    """An upstream request failed, or the upstream is gone. Deliberately carries no text."""


def stdio_connector(command: Sequence[str]) -> Connector:
    """Connector that spawns ``command`` with ``stdio_client`` (ADR-0006 §2).

    ``env=dict(os.environ)``: without it the SDK passes only a 12-variable allowlist
    (``mcp/client/stdio.py:76-91``, ``129``). ``cwd=None`` inherits the working directory. The
    child's stderr is the proxy's stderr (``errlog``, ``mcp/client/stdio.py:115-131``).
    """
    if not command:
        raise ValueError("the upstream command is empty")
    params = StdioServerParameters(
        command=command[0],
        args=list(command[1:]),
        env=dict(os.environ),
        cwd=None,
        # Strict decoding would crash the SDK's reader on one invalid byte (E2-F1).
        encoding_error_handler="replace",
    )

    def connect() -> AbstractAsyncContextManager[StreamPair]:
        # ``sys.stderr`` is read at call time: the SDK's default is bound at import.
        return stdio_client(params, errlog=sys.stderr)

    return connect


def describe_failure(exc: BaseException) -> str:
    """Types (and MCP error codes) of ``exc`` and, for a group, of its leaf exceptions.

    Never includes exception messages: they may echo upstream content.
    For example ``ExceptionGroup[MCPError(code=-32000), OSError]``.
    """

    def one(leaf: BaseException) -> str:
        name = type(leaf).__name__
        return f"{name}(code={leaf.code})" if isinstance(leaf, MCPError) else name

    if not isinstance(exc, BaseExceptionGroup):
        return one(exc)
    leaves: list[str] = []

    def walk(group: BaseExceptionGroup[BaseException]) -> None:
        for inner in group.exceptions:
            if isinstance(inner, BaseExceptionGroup):
                walk(inner)
            else:
                leaves.append(one(inner))

    walk(exc)
    return f"{type(exc).__name__}[{', '.join(leaves)}]"


def _is_too_deep(exc: Exception) -> bool:
    """Whether ``exc`` is pydantic's "recursion limit exceeded" JSON error."""
    return isinstance(exc, ValidationError) and any(
        "recursion limit" in error["msg"] for error in exc.errors()
    )


def _payload_bytes(value: Any, limit: int) -> int:
    """Approximate JSON size in bytes of ``value``; stops as soon as it is past ``limit``.

    Every visited node counts at least one byte (its separator), so a huge array of numbers,
    empty strings, dicts or lists cannot pass as size zero. Strings count their UTF-8 bytes plus
    quotes, containers their brackets, other scalars the length of their text. Iterative, so a
    deeply nested value cannot exhaust the stack. This bounds a result; it is not exact.
    """
    total = 0
    stack = [value]
    while stack:
        if total > limit:
            return total
        item = stack.pop()
        total += 1
        if isinstance(item, str):
            total += (len(item) if item.isascii() else len(item.encode("utf-8", "replace"))) + 2
        elif isinstance(item, dict):
            total += 2
            stack.extend(item.keys())
            stack.extend(item.values())
        elif isinstance(item, list):
            total += 2
            stack.extend(item)
        else:
            total += len(str(item))
    return total


class _EofSignallingStream:
    """Read-stream wrapper that sets an event when the upstream connection reaches EOF.

    It also refuses an oversized result (E2-F3): a response whose content is larger than
    ``max_result_bytes`` is replaced by a JSON-RPC error for the same request, so the pending
    call fails with the fixed upstream-failure error and the session carries on. The SDK has
    already read the line when it gets here; the cap keeps the result out of the pipeline.

    The dispatcher reads with ``async for`` (``mcp/shared/jsonrpc_dispatcher.py:517``), so EOF
    is otherwise invisible to the session's owner until the next request fails.
    """

    def __init__(
        self,
        inner: ReadStream[SessionMessage | Exception],
        eof: anyio.Event,
        max_result_bytes: int,
    ) -> None:
        self._inner = inner
        self._eof = eof
        self._max_result_bytes = max_result_bytes

    def _bounded(self, item: SessionMessage | Exception) -> SessionMessage | Exception:
        if not isinstance(item, SessionMessage) or not isinstance(item.message, JSONRPCResponse):
            return item
        if _payload_bytes(item.message.result, self._max_result_bytes) <= self._max_result_bytes:
            return item
        logger.warning("upstream result larger than %d bytes refused", self._max_result_bytes)
        refusal = JSONRPCError(
            jsonrpc="2.0",
            id=item.message.id,
            error=ErrorData(code=INTERNAL_ERROR, message="result too large"),
        )
        return SessionMessage(refusal, metadata=item.metadata)

    @property
    def last_context(self) -> Any:
        # Context-aware streams expose the sender's context; the dispatcher reads it duck-typed.
        return getattr(self._inner, "last_context", None)

    async def receive(self) -> SessionMessage | Exception:
        try:
            return self._bounded(await self._inner.receive())
        except (anyio.EndOfStream, anyio.ClosedResourceError, anyio.BrokenResourceError):
            self._eof.set()
            raise

    async def aclose(self) -> None:
        self._eof.set()
        await self._inner.aclose()

    def __aiter__(self) -> _EofSignallingStream:
        return self

    async def __anext__(self) -> SessionMessage | Exception:
        try:
            return await self.receive()
        except anyio.EndOfStream:
            raise StopAsyncIteration from None

    async def __aenter__(self) -> _EofSignallingStream:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> bool | None:
        await self.aclose()
        return None


class Upstream:
    """Owns the upstream session; ``run`` it in a task group, then use the request methods."""

    def __init__(
        self,
        connect: Connector,
        *,
        on_tools_changed: Callable[[], Awaitable[None]],
        client_info: types.Implementation,
        startup_timeout: float = STARTUP_TIMEOUT_SECONDS,
        max_result_bytes: int = DEFAULT_MAX_RESULT_BYTES,
    ) -> None:
        self._max_result_bytes = max_result_bytes
        self._connect = connect
        self._on_tools_changed = on_tools_changed
        self._client_info = client_info
        self._startup_timeout = startup_timeout
        self._settled = anyio.Event()  # set once ready or gone
        self._session: ClientSession | None = None
        self._gone = False
        self._gone_event = anyio.Event()  # set by ``_mark_gone``; ends calls still waiting
        self._shutting_down = False

    # ----------------------------------------------------------------------- state

    @property
    def gone(self) -> bool:
        """Whether the upstream has failed for good (degraded serving)."""
        return self._gone

    @property
    def protocol_version(self) -> str | None:
        """The protocol version negotiated with the upstream, once ready."""
        return self._session.protocol_version if self._session is not None else None

    def shutdown(self) -> None:
        """Note that the proxy is stopping, so tearing the session down is not a failure."""
        self._shutting_down = True

    def _mark_gone(self, why: str) -> None:
        if not self._gone:
            self._gone = True
            if not self._shutting_down:
                logger.warning(
                    "upstream MCP server unavailable (%s); serving errors until shutdown", why
                )
        self._settled.set()
        self._gone_event.set()

    # ----------------------------------------------------------------------- lifecycle

    async def run(self) -> None:
        """Connect, negotiate and hold the session until EOF. Never raises an ``Exception``."""
        why = "connection closed"
        failure: str | None = None
        try:
            async with anyio.create_task_group() as task_group:
                task_group.start_soon(self._startup_watchdog, task_group.cancel_scope)
                await self._connect_and_hold()
                task_group.cancel_scope.cancel()
        except Exception as exc:
            failure = describe_failure(exc)
            why = failure
        finally:
            if not self._settled.is_set():
                # Keep the cause: "did not complete" alone is only for a cancelled startup.
                why = (
                    "startup did not complete" if failure is None else f"startup failed: {failure}"
                )
            self._mark_gone(why)

    async def _startup_watchdog(self, scope: anyio.CancelScope) -> None:
        with anyio.move_on_after(self._startup_timeout):
            await self._settled.wait()
            return
        if not self._settled.is_set():
            logger.warning("upstream MCP server did not start within %.0f s", self._startup_timeout)
            scope.cancel()

    async def _connect_and_hold(self) -> None:
        eof = anyio.Event()
        async with self._connect() as (read_stream, write_stream):
            session = ClientSession(
                _EofSignallingStream(read_stream, eof, self._max_result_bytes),
                write_stream,
                message_handler=self._on_message,
                client_info=self._client_info,
            )
            async with session:
                await self._negotiate(session)
                self._session = session
                self._settled.set()
                await self._hold(session, eof)

    @staticmethod
    async def _negotiate(session: ClientSession) -> None:
        try:
            await session.initialize()
        except MCPError as exc:
            if exc.code == CONNECTION_CLOSED:
                raise
            # The upstream answered ``initialize`` with an error: try the modern era once.
            try:
                await session.discover()
            except Exception as fallback:
                # Codes and types only: messages may echo upstream content.
                logger.warning(
                    "upstream rejected initialize (MCPError code=%d); server/discover failed: %s",
                    exc.code,
                    describe_failure(fallback),
                )
                raise

    async def _hold(self, session: ClientSession, eof: anyio.Event) -> None:
        if session.protocol_version in MODERN_PROTOCOL_VERSIONS:
            # Modern-era ``list_changed`` travels only on a listen stream (S4 Q4). Its events
            # are teed to ``_on_message``; the loop only drains the subscription's backlog.
            # ``SubscriptionLost`` / ``MCPError`` propagate: that is an upstream failure.
            async with listen(session, tools_list_changed=True) as subscription:
                async for _event in subscription:
                    pass
            logger.warning("upstream closed its listen stream; tool-list changes are not forwarded")
        await eof.wait()
        self._mark_gone("connection closed")

    async def _on_message(self, message: types.ServerNotification | Exception) -> None:
        if isinstance(message, Exception):
            logger.warning("unreadable message from the upstream: %s", type(message).__name__)
            if _is_too_deep(message):
                # The dropped line may be the answer to a pending call: end it (E2-F2).
                self._mark_gone("a message nested too deeply to parse")
        elif isinstance(message, types.ToolListChangedNotification):
            await self._on_tools_changed()

    # ----------------------------------------------------------------------- requests

    async def _ready_session(self) -> ClientSession:
        with anyio.move_on_after(self._startup_timeout):
            await self._settled.wait()
        if self._gone or self._session is None:
            raise UpstreamError
        return self._session

    async def list_tools(self) -> list[types.Tool]:
        """Every tool the upstream lists, following ``nextCursor`` within the bounds."""
        session = await self._ready_session()
        tools: list[types.Tool] = []
        cursor: str | None = None
        try:
            for _page in range(MAX_TOOL_PAGES):
                params = types.PaginatedRequestParams(cursor=cursor) if cursor is not None else None
                result = await session.list_tools(params=params)
                tools.extend(result.tools)
                if len(tools) > MAX_TOOLS:
                    logger.warning("upstream listed more than %d tools", MAX_TOOLS)
                    raise UpstreamError
                cursor = result.next_cursor
                if cursor is None:
                    return tools
        except UpstreamError:
            raise
        except Exception as exc:
            logger.warning("upstream tools/list failed: %s", type(exc).__name__)
            raise UpstreamError from None
        logger.warning("upstream tools/list needs more than %d pages", MAX_TOOL_PAGES)
        raise UpstreamError

    async def prepare_call(self) -> None:
        """Settle readiness before the pipeline's final taint check."""
        await self._ready_session()

    async def _until_gone(self, request: Awaitable[types.CallToolResult]) -> types.CallToolResult:
        """Await ``request``, but fail as soon as the upstream is gone (E2-F1).

        The SDK leaves a pending request waiting when its reader dies, so the wait is raced
        against ``_mark_gone``.
        """
        result: list[types.CallToolResult] = []

        async def run(scope: anyio.CancelScope) -> None:
            result.append(await request)
            scope.cancel()

        async def watch(scope: anyio.CancelScope) -> None:
            await self._gone_event.wait()
            scope.cancel()

        async with anyio.create_task_group() as task_group:
            task_group.start_soon(run, task_group.cancel_scope)
            task_group.start_soon(watch, task_group.cancel_scope)
        if not result:
            raise UpstreamError
        return result[0]

    async def call_tool(
        self, name: str, arguments: dict[str, Any] | None, *, prepared: bool = False
    ) -> types.CallToolResult:
        """Call one upstream tool. Any failure, including ``InputRequiredResult``, raises."""
        if prepared:
            if self._gone or self._session is None:
                raise UpstreamError
            session = self._session
        else:
            session = await self._ready_session()
        try:
            return await self._until_gone(session.call_tool(name, arguments))
        except Exception as exc:
            logger.warning("upstream tools/call failed: %s", type(exc).__name__)
            raise UpstreamError from None
