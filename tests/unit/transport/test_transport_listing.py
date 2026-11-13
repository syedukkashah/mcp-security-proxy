"""ADR-0006 §4: tool listing (sanitizing, hiding, name integrity, pagination, pruning)."""

from __future__ import annotations

from pathlib import Path

import anyio
import pytest
from mcp.client.subscriptions import listen
from mcp.shared.exceptions import MCPError
from mcp_types import INTERNAL_ERROR, TextContent
from transport_harness import (
    ERAS,
    SENTINEL_META,
    Era,
    FixtureUpstream,
    dump,
    predicate,
    proxied,
    rich_echo_tool,
    tool,
)

from mcp_security_proxy.core import EventType, TrustStatus, Verdict
from mcp_security_proxy.transport import MAX_TOOL_PAGES, MAX_TOOLS, UPSTREAM_FAILURE_MESSAGE

UPSTREAM_ERA_IDS = ["upstream-handshake", "upstream-modern"]
UPSTREAM_ERAS = (False, True)  # FixtureUpstream(modern_only=...)


def _text(content: object) -> str:
    assert isinstance(content, TextContent)
    return content.text


@pytest.mark.anyio
@pytest.mark.parametrize("modern_only", UPSTREAM_ERAS, ids=UPSTREAM_ERA_IDS)
@pytest.mark.parametrize("client_era", ERAS)
async def test_client_receives_sanitized_descriptor(
    tmp_path: Path, client_era: Era, modern_only: bool
) -> None:
    upstream = FixtureUpstream([rich_echo_tool("Echo text back.")], modern_only=modern_only)
    async with proxied(upstream.connector(), tmp_path, client_era=client_era) as p:
        listed = await p.session.list_tools()
    assert listed.next_cursor is None
    # No _meta, icons, execution or annotation title: only the descriptor's fields. No
    # outputSchema either in deterministic mode (P2-08 F1, see test_transport_structured.py).
    assert [dump(t) for t in listed.tools] == [
        {
            "name": "echo",
            "title": "Echo",
            "description": "Echo text back.",
            "inputSchema": {"type": "object", "properties": {"text": {"type": "string"}}},
            "annotations": {"readOnlyHint": True},
        }
    ]
    assert SENTINEL_META not in listed.model_dump_json()


@pytest.mark.anyio
async def test_blocked_tools_are_hidden_and_escalated_tools_listed(tmp_path: Path) -> None:
    async with proxied(FixtureUpstream().connector(), tmp_path) as p:
        names = [t.name for t in (await p.session.list_tools()).tools]
    assert "danger" not in names  # BLOCK -> hidden
    assert "ask" in names  # ESCALATE -> listed (its calls are blocked until Phase 4)
    assert "echo" in names
    danger = [e for e in p.events if e.tool_name == "danger"]
    assert [(e.event_type, e.verdict) for e in danger] == [(EventType.TOOLS_CHECKED, Verdict.BLOCK)]


@pytest.mark.anyio
async def test_invalid_and_duplicate_names_are_dropped_and_recorded(tmp_path: Path) -> None:
    bad_name = "bad name SENTINEL_TOOL_NAME"
    tools = [tool("echo"), tool(bad_name), tool("x" * 129), tool("dup"), tool("dup")]
    upstream = FixtureUpstream(tools)
    async with proxied(upstream.connector(), tmp_path) as p:
        names = [t.name for t in (await p.session.list_tools()).tools]
        call = await p.session.call_tool("dup", {})
    assert names == ["echo"]
    invalid = list(filter(predicate(reason_codes=("transport.invalid_tool_name",)), p.events))
    assert [(e.event_type, e.tool_name, e.verdict) for e in invalid] == [
        (EventType.TOOLS_CHECKED, None, Verdict.BLOCK)
    ] * 2
    duplicate = list(filter(predicate(reason_codes=("transport.duplicate_tool_name",)), p.events))
    assert [(e.event_type, e.tool_name) for e in duplicate] == [
        (EventType.TOOLS_CHECKED, "dup")
    ] * 2
    assert "SENTINEL_TOOL_NAME" not in p.events_json()
    # A dropped duplicate was never checked, so a call to it is an unknown tool, not forwarded.
    assert call.is_error
    assert "policy.unknown_tool" in _text(call.content[0])
    assert "dup" not in upstream.calls


@pytest.mark.anyio
@pytest.mark.parametrize("modern_only", UPSTREAM_ERAS, ids=UPSTREAM_ERA_IDS)
async def test_listing_follows_every_upstream_page(tmp_path: Path, modern_only: bool) -> None:
    tools = [tool(f"t{i}") for i in range(7)]
    upstream = FixtureUpstream(tools, page_size=2, modern_only=modern_only)
    async with proxied(upstream.connector(), tmp_path, client_era="modern") as p:
        listed = await p.session.list_tools()
    assert listed.next_cursor is None
    # Unknown tools escalate by default, so they stay visible.
    assert [t.name for t in listed.tools] == [f"t{i}" for i in range(7)]


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("count", "page_size"),
    [(MAX_TOOL_PAGES + 1, 1), (MAX_TOOLS + 1, None)],
    ids=["too-many-pages", "too-many-tools"],
)
async def test_listing_bounds_are_upstream_failures(
    tmp_path: Path, count: int, page_size: int | None
) -> None:
    upstream = FixtureUpstream([tool(f"t{i}") for i in range(count)], page_size=page_size)
    async with proxied(upstream.connector(), tmp_path) as p:
        with pytest.raises(MCPError) as exc_info:
            await p.session.list_tools()
        # Exceeding a bound is not a crash: the upstream is still there.
        gone = p.proxy.upstream.gone
    assert not gone
    assert exc_info.value.code == INTERNAL_ERROR
    assert exc_info.value.message == UPSTREAM_FAILURE_MESSAGE
    assert [(e.event_type, e.tool_name, e.reason_codes) for e in p.events] == [
        (EventType.TOOLS_CHECKED, None, ("transport.upstream_failure",))
    ]
    assert p.exit_code == 0


@pytest.mark.anyio
async def test_exactly_the_page_bound_is_accepted(tmp_path: Path) -> None:
    upstream = FixtureUpstream([tool(f"t{i}") for i in range(MAX_TOOL_PAGES)], page_size=1)
    async with proxied(upstream.connector(), tmp_path) as p:
        listed = await p.session.list_tools()
    assert len(listed.tools) == MAX_TOOL_PAGES


@pytest.mark.anyio
async def test_relisting_prunes_tools_the_upstream_stopped_listing(tmp_path: Path) -> None:
    upstream = FixtureUpstream()
    async with proxied(upstream.connector(), tmp_path) as p:
        await p.session.list_tools()
        upstream.tools = [t for t in upstream.tools if t.name != "echo"]
        names = [t.name for t in (await p.session.list_tools()).tools]
        result = await p.session.call_tool("echo", {"text": "hi"})
    assert "echo" not in names
    assert result.is_error
    assert "policy.unknown_tool" in _text(result.content[0])
    assert "echo" not in upstream.calls


@pytest.mark.anyio
@pytest.mark.parametrize("modern_only", UPSTREAM_ERAS, ids=UPSTREAM_ERA_IDS)
@pytest.mark.parametrize("client_era", ERAS)
async def test_list_changed_is_forwarded_and_a_rug_pull_is_hidden(
    tmp_path: Path, client_era: Era, modern_only: bool
) -> None:
    upstream = FixtureUpstream(modern_only=modern_only)
    async with proxied(upstream.connector(), tmp_path, client_era=client_era) as p:
        assert "echo" in [t.name for t in (await p.session.list_tools()).tools]
        if client_era == "modern":
            # Modern-era clients receive list_changed only on a listen stream.
            async with listen(p.session, tools_list_changed=True) as subscription:
                assert subscription.honored.tools_list_changed is True
                await p.session.call_tool("mutate", {})
                with anyio.fail_after(5):
                    event = await subscription.__anext__()
            assert type(event).__name__ == "ToolsListChanged"
        else:
            await p.session.call_tool("mutate", {})
            with anyio.fail_after(5):
                while "notifications/tools/list_changed" not in p.notifications:
                    await anyio.sleep(0.01)
        names = [t.name for t in (await p.session.list_tools()).tools]
        result = await p.session.call_tool("echo", {"text": "hi"})
    assert "echo" not in names  # the changed descriptor no longer matches its pin
    assert result.is_error
    assert "pinning.changed" in _text(result.content[0])
    assert upstream.calls.count("echo") == 0
    changed = [e for e in p.events if e.tool_name == "echo" and e.trust is TrustStatus.CHANGED]
    assert changed
    assert all(e.verdict is Verdict.BLOCK for e in changed)


@pytest.mark.anyio
async def test_listen_streams_are_narrowed_to_tool_changes(tmp_path: Path) -> None:
    upstream = FixtureUpstream()
    async with (
        proxied(upstream.connector(), tmp_path, client_era="modern") as p,
        listen(
            p.session,
            tools_list_changed=True,
            prompts_list_changed=True,
            resources_list_changed=True,
        ) as subscription,
    ):
        honored = subscription.honored
    assert honored.tools_list_changed is True
    assert honored.prompts_list_changed is None
    assert honored.resources_list_changed is None
