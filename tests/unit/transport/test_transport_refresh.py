"""Re-listing on upstream ``tools/list_changed`` (orchestrator decision on P2-03 open question 1).

The proxy re-lists the upstream and runs ``check_tools(..., complete_for=server_id)`` before it
forwards the notification, so a client that never re-lists still cannot call a changed tool
under its old pin. Listings are serialized and bursts of notifications coalesce.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

import anyio
import pytest
from mcp_types import TextContent
from transport_harness import (
    ERAS,
    SENTINEL_OUTPUT,
    Era,
    FixtureUpstream,
    Proxied,
    proxied,
)

from mcp_security_proxy.core import EventType, SecurityEvent, TrustStatus, Verdict
from mcp_security_proxy.transport import EXIT_CLEAN

UPSTREAM_ERA_IDS = ["upstream-handshake", "upstream-modern"]


def _text(content: object) -> str:
    assert isinstance(content, TextContent)
    return content.text


def _echo_changed(event: SecurityEvent) -> bool:
    return (
        event.event_type is EventType.TOOLS_CHECKED
        and event.tool_name == "echo"
        and event.trust is TrustStatus.CHANGED
    )


async def _wait_until(condition: Callable[[], bool]) -> None:
    with anyio.fail_after(5):
        while not condition():
            await anyio.sleep(0.01)


def _changed_events(p: Proxied) -> list[SecurityEvent]:
    return [e for e in p.events if _echo_changed(e)]


@pytest.mark.anyio
@pytest.mark.parametrize("modern_only", [False, True], ids=UPSTREAM_ERA_IDS)
@pytest.mark.parametrize("client_era", ERAS)
async def test_rug_pull_via_list_changed_is_blocked_without_a_client_relist(
    tmp_path: Path, client_era: Era, modern_only: bool
) -> None:
    upstream = FixtureUpstream(modern_only=modern_only)
    async with proxied(upstream.connector(), tmp_path, client_era=client_era) as p:
        await p.session.list_tools()
        await p.session.call_tool("mutate", {})  # changes echo and sends list_changed
        await _wait_until(lambda: bool(_changed_events(p)))
        # The client never re-lists: the call is still checked against the new descriptor.
        result = await p.session.call_tool("echo", {"text": "hi"})
    assert result.is_error
    assert "pinning.changed" in _text(result.content[0])
    assert "echo" not in upstream.calls
    assert all(e.verdict is Verdict.BLOCK for e in _changed_events(p))


@pytest.mark.anyio
async def test_the_notification_is_forwarded_only_after_the_refresh(tmp_path: Path) -> None:
    upstream = FixtureUpstream()
    async with proxied(upstream.connector(), tmp_path, client_era="handshake") as p:
        await p.session.list_tools()
        await p.session.call_tool("mutate", {})
        await _wait_until(lambda: "notifications/tools/list_changed" in p.notifications)
        # No further waiting: the re-check happened before the client was told.
        refreshed_before_notify = bool(_changed_events(p))
    assert refreshed_before_notify


@pytest.mark.anyio
async def test_bursts_coalesce_and_listings_are_serialized(tmp_path: Path) -> None:
    upstream = FixtureUpstream()
    async with proxied(upstream.connector(), tmp_path) as p:
        await p.session.list_tools()
        base = upstream.list_calls
        upstream.list_gate = anyio.Event()
        # One notification starts an internal re-list, which the gate holds at the upstream.
        await p.session.call_tool("notify", {"count": 1})
        await _wait_until(lambda: upstream.list_calls == base + 1)
        async with anyio.create_task_group() as task_group:
            # Five more notifications and a client listing arrive during that re-list.
            await p.session.call_tool("notify", {"count": 5})
            task_group.start_soon(p.session.list_tools)
            await anyio.sleep(0.3)
            held = upstream.list_calls
            upstream.list_gate.set()
        await _wait_until(lambda: upstream.list_calls >= base + 3)
        await anyio.sleep(0.3)
        total = upstream.list_calls
    assert held == base + 1  # nothing else reached the upstream while one listing was running
    # The running re-list, the client's listing and ONE re-list for the five notifications.
    assert total == base + 3
    assert upstream.max_active_lists == 1


@pytest.mark.anyio
async def test_a_failed_internal_relist_is_an_upstream_failure_and_fails_closed(
    tmp_path: Path,
) -> None:
    upstream = FixtureUpstream()
    async with proxied(upstream.connector(), tmp_path, client_era="handshake") as p:
        await p.session.list_tools()
        upstream.fail_lists = True
        await p.session.call_tool("mutate", {})
        await _wait_until(lambda: "notifications/tools/list_changed" in p.notifications)
        result = await p.session.call_tool("echo", {"text": "hi"})
        gone = p.proxy.upstream.gone
    failures = [e for e in p.events if e.reason_codes == ("transport.upstream_failure",)]
    assert [(e.event_type, e.tool_name) for e in failures] == [(EventType.TOOLS_CHECKED, None)]
    # The stale descriptor cache was dropped: echo is now an unknown tool and is not forwarded.
    assert result.is_error
    assert "policy.unknown_tool" in _text(result.content[0])
    assert "echo" not in upstream.calls
    assert not gone  # a refused listing is not a crash
    assert p.exit_code == EXIT_CLEAN
    assert SENTINEL_OUTPUT not in p.events_json()
