"""The upstream startup failure log keeps the cause: types and MCP error codes, never messages."""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

import anyio
import pytest
from mcp.shared.exceptions import MCPError
from mcp.shared.message import SessionMessage
from mcp_types import ErrorData, JSONRPCError, JSONRPCRequest
from transport_harness import (
    SENTINEL_OUTPUT,
    failing_connector,
    hanging_connector,
    proxied,
)

from mcp_security_proxy.transport.upstream import Connector, StreamPair, describe_failure

LOGGER = "mcp_security_proxy.transport.upstream"


def _unavailable(caplog: pytest.LogCaptureFixture) -> list[str]:
    return [
        r.getMessage()
        for r in caplog.records
        if r.name == LOGGER and "unavailable" in r.getMessage()
    ]


def closes_during_initialize() -> Connector:
    """An upstream that reads the ``initialize`` request and then closes its stdout."""

    @asynccontextmanager
    async def connect() -> AsyncIterator[StreamPair]:
        to_client, client_read = anyio.create_memory_object_stream[SessionMessage | Exception](1)
        client_write, from_client = anyio.create_memory_object_stream[SessionMessage](1)

        async def upstream() -> None:
            async with to_client, from_client:
                await from_client.receive()  # the initialize request; never answered

        async with anyio.create_task_group() as task_group:
            task_group.start_soon(upstream)
            async with client_read, client_write:
                yield client_read, client_write

    return connect


def rejects_initialize_and_discover() -> Connector:
    """An upstream that answers every request with an error (-32603), quoting a sentinel."""

    @asynccontextmanager
    async def connect() -> AsyncIterator[StreamPair]:
        to_client, client_read = anyio.create_memory_object_stream[SessionMessage | Exception](4)
        client_write, from_client = anyio.create_memory_object_stream[SessionMessage](4)

        async def upstream() -> None:
            async with to_client, from_client:
                async for received in from_client:
                    request = received.message
                    if isinstance(request, JSONRPCRequest):
                        error = ErrorData(code=-32603, message=SENTINEL_OUTPUT)
                        reply = JSONRPCError(jsonrpc="2.0", id=request.id, error=error)
                        await to_client.send(SessionMessage(reply))

        async with anyio.create_task_group() as task_group:
            task_group.start_soon(upstream)
            async with client_read, client_write:
                yield client_read, client_write
            task_group.cancel_scope.cancel()

    return connect


def test_describe_failure_lists_leaf_types_and_codes_but_no_messages() -> None:
    nested = ExceptionGroup(
        "outer " + SENTINEL_OUTPUT,
        [
            ExceptionGroup("inner", [MCPError(-32602, SENTINEL_OUTPUT), OSError(SENTINEL_OUTPUT)]),
            RuntimeError(SENTINEL_OUTPUT),
        ],
    )
    assert describe_failure(nested) == (
        "ExceptionGroup[MCPError(code=-32602), OSError, RuntimeError]"
    )
    assert describe_failure(MCPError(-32000, SENTINEL_OUTPUT)) == "MCPError(code=-32000)"
    assert describe_failure(FileNotFoundError(SENTINEL_OUTPUT)) == "FileNotFoundError"


@pytest.mark.anyio
async def test_a_start_failure_logs_its_type(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.WARNING, logger=LOGGER)
    connect = failing_connector(FileNotFoundError("no such upstream " + SENTINEL_OUTPUT))
    async with proxied(connect, tmp_path) as p:
        await anyio.wait_all_tasks_blocked()
        assert p.proxy.upstream.gone
    assert _unavailable(caplog) == [
        "upstream MCP server unavailable (startup failed: ExceptionGroup[FileNotFoundError]);"
        " serving errors until shutdown"
    ]
    assert SENTINEL_OUTPUT not in caplog.text


@pytest.mark.anyio
async def test_a_connection_closed_during_initialize_logs_the_mcp_error_code(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.WARNING, logger=LOGGER)
    async with proxied(closes_during_initialize(), tmp_path) as p:
        with anyio.fail_after(5):
            while not p.proxy.upstream.gone:
                await anyio.sleep(0.01)
    (line,) = _unavailable(caplog)
    assert "(startup failed: ExceptionGroup[" in line
    assert "MCPError(code=-32000)" in line  # CONNECTION_CLOSED


@pytest.mark.anyio
async def test_a_startup_timeout_still_says_it_did_not_complete(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.WARNING, logger=LOGGER)
    async with proxied(hanging_connector(), tmp_path, startup_timeout=0.2) as p:
        with anyio.fail_after(5):
            while not p.proxy.upstream.gone:
                await anyio.sleep(0.01)
    assert _unavailable(caplog) == [
        "upstream MCP server unavailable (startup did not complete); serving errors until shutdown"
    ]
    assert "did not start within" in caplog.text


@pytest.mark.anyio
async def test_a_failed_discover_fallback_logs_both_codes(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.WARNING, logger=LOGGER)
    async with proxied(rejects_initialize_and_discover(), tmp_path) as p:
        with anyio.fail_after(5):
            while not p.proxy.upstream.gone:
                await anyio.sleep(0.01)
    assert (
        "upstream rejected initialize (MCPError code=-32603); "
        "server/discover failed: MCPError(code=-32603)"
    ) in caplog.text
    (line,) = _unavailable(caplog)
    assert "(startup failed: ExceptionGroup[MCPError(code=-32603)])" in line
    assert SENTINEL_OUTPUT not in caplog.text
