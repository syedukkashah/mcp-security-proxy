"""ADR-0006 §2, §3 and §6: negotiation, startup and upstream failure."""

from __future__ import annotations

from pathlib import Path

import anyio
import pytest
from mcp.shared.exceptions import MCPError
from mcp_types import INTERNAL_ERROR
from transport_harness import (
    ERAS,
    SENTINEL_OUTPUT,
    Era,
    FixtureUpstream,
    failing_connector,
    hanging_connector,
    proxied,
)

from mcp_security_proxy.core import EventType, Verdict
from mcp_security_proxy.transport import (
    EXIT_CLEAN,
    EXIT_UPSTREAM_FAILED,
    UPSTREAM_FAILURE_MESSAGE,
)

UPSTREAM_ERA_IDS = ["upstream-handshake", "upstream-modern"]
FAILURE = ("transport.upstream_failure",)


def _assert_upstream_failure(exc: MCPError) -> None:
    assert exc.code == INTERNAL_ERROR
    assert exc.message == UPSTREAM_FAILURE_MESSAGE
    assert exc.data is None


@pytest.mark.anyio
async def test_handshake_is_negotiated_first(tmp_path: Path) -> None:
    upstream = FixtureUpstream()
    async with proxied(upstream.connector(), tmp_path, client_era="modern") as p:
        await p.session.list_tools()
        version = p.proxy.upstream.protocol_version
    assert version == "2025-11-25"
    assert upstream.protocol_versions == ["2025-11-25"]


@pytest.mark.anyio
async def test_discover_is_tried_after_initialize_gets_an_mcp_error(tmp_path: Path) -> None:
    upstream = FixtureUpstream(modern_only=True)
    async with proxied(upstream.connector(), tmp_path) as p:
        await p.session.list_tools()
        version = p.proxy.upstream.protocol_version
    assert upstream.received_methods == ["initialize"]
    assert version == "2026-07-28"
    assert upstream.protocol_versions == ["2026-07-28"]


@pytest.mark.anyio
@pytest.mark.parametrize("modern_only", [False, True], ids=UPSTREAM_ERA_IDS)
@pytest.mark.parametrize("client_era", ERAS)
async def test_upstream_crash_mid_call_then_degraded_serving(
    tmp_path: Path, client_era: Era, modern_only: bool
) -> None:
    upstream = FixtureUpstream(modern_only=modern_only)
    async with proxied(upstream.connector(), tmp_path, client_era=client_era) as p:
        await p.session.list_tools()
        with anyio.fail_after(10), pytest.raises(MCPError) as crash:
            await p.session.call_tool("crash", {})
        _assert_upstream_failure(crash.value)
        with anyio.fail_after(10):
            while not p.proxy.upstream.gone:
                await anyio.sleep(0.01)
        # Degraded serving: every later tools/* request gets the same fixed error.
        with pytest.raises(MCPError) as relist:
            await p.session.list_tools()
        _assert_upstream_failure(relist.value)
        with pytest.raises(MCPError) as recall:
            await p.session.call_tool("echo", {"text": "hi"})
        _assert_upstream_failure(recall.value)
        # Blocked calls are still refused by policy without touching the upstream.
        blocked = await p.session.call_tool("danger", {})
        assert blocked.is_error
    assert p.exit_code == EXIT_UPSTREAM_FAILED
    failures = [(e.event_type, e.tool_name) for e in p.events if e.reason_codes == FAILURE]
    assert failures == [
        (EventType.RESULT_CHECKED, "crash"),
        (EventType.TOOLS_CHECKED, None),
        (EventType.RESULT_CHECKED, "echo"),
    ]
    assert all(e.verdict is Verdict.BLOCK for e in p.events if e.reason_codes == FAILURE)


@pytest.mark.anyio
async def test_an_upstream_error_response_does_not_degrade_the_proxy(tmp_path: Path) -> None:
    upstream = FixtureUpstream()
    async with proxied(upstream.connector(), tmp_path) as p:
        await p.session.list_tools()
        with pytest.raises(MCPError) as exc_info:
            await p.session.call_tool("protocol_error", {})
        echoed = await p.session.call_tool("echo", {"text": "still here"})
    _assert_upstream_failure(exc_info.value)
    assert SENTINEL_OUTPUT not in str(exc_info.value.error)
    assert not echoed.is_error
    assert p.exit_code == EXIT_CLEAN
    failures = [(e.event_type, e.tool_name) for e in p.events if e.reason_codes == FAILURE]
    assert failures == [(EventType.RESULT_CHECKED, "protocol_error")]


@pytest.mark.anyio
@pytest.mark.parametrize("client_era", ERAS)
async def test_upstream_start_failure(tmp_path: Path, client_era: Era) -> None:
    connect = failing_connector(FileNotFoundError("no such upstream " + SENTINEL_OUTPUT))
    async with proxied(connect, tmp_path, client_era=client_era) as p:
        with pytest.raises(MCPError) as exc_info:
            await p.session.list_tools()
        gone = p.proxy.upstream.gone
    _assert_upstream_failure(exc_info.value)
    assert gone
    assert p.exit_code == EXIT_UPSTREAM_FAILED
    assert [(e.event_type, e.tool_name, e.reason_codes) for e in p.events] == [
        (EventType.TOOLS_CHECKED, None, FAILURE)
    ]


@pytest.mark.anyio
async def test_startup_timeout_is_an_upstream_failure(tmp_path: Path) -> None:
    async with proxied(hanging_connector(), tmp_path, startup_timeout=0.3) as p:
        with anyio.fail_after(5), pytest.raises(MCPError) as exc_info:
            await p.session.list_tools()
    _assert_upstream_failure(exc_info.value)
    assert p.exit_code == EXIT_UPSTREAM_FAILED


@pytest.mark.anyio
@pytest.mark.parametrize("client_era", ERAS)
async def test_initialize_is_answered_before_the_upstream_is_ready(
    tmp_path: Path, client_era: Era
) -> None:
    release = anyio.Event()
    async with proxied(hanging_connector(release), tmp_path, client_era=client_era) as p:
        # The handshake above completed while the upstream had not even connected.
        assert not p.proxy.upstream.gone
        release.set()
        with pytest.raises(MCPError) as exc_info:
            await p.session.list_tools()
    _assert_upstream_failure(exc_info.value)


@pytest.mark.anyio
async def test_clean_shutdown_exits_zero(tmp_path: Path) -> None:
    async with proxied(FixtureUpstream().connector(), tmp_path) as p:
        await p.session.list_tools()
    assert p.exit_code == EXIT_CLEAN
