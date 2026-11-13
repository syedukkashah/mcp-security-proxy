"""ADR-0006 §5 and §7: tool calls, fixed texts, result rebuilding, the marker seam, mode none."""

from __future__ import annotations

from pathlib import Path

import pytest
from mcp_types import EmbeddedResource, ImageContent, TextContent, TextResourceContents
from transport_harness import (
    ERAS,
    SENTINEL_ARG,
    SENTINEL_DESCRIPTION,
    SENTINEL_META,
    SENTINEL_OUTPUT,
    Era,
    FixtureUpstream,
    dump,
    proxied,
)

from mcp_security_proxy.core import (
    ContentDigest,
    ContentItem,
    DecisionContext,
    DefenseMode,
    EventType,
    ToolResult,
    Verdict,
)
from mcp_security_proxy.pipeline import DefensePipeline
from mcp_security_proxy.telemetry import MemoryEventSink
from mcp_security_proxy.transport import (
    BLOCKED_CALL_TEMPLATE,
    WITHHELD_RESULT_TEMPLATE,
    ProxyServer,
    server_side,
)

UPSTREAM_ERA_IDS = ["upstream-handshake", "upstream-modern"]


def _text(content: object) -> str:
    assert isinstance(content, TextContent)
    return content.text


class NeverCollides:
    """Test markers' collision check: never withholds (``ResultMarker.would_withhold``)."""

    def would_withhold(self, result: ToolResult) -> bool:
        return False


class FakeMarker(NeverCollides):
    """A ``ResultMarker`` that prefixes text items and records what it was given."""

    def __init__(self) -> None:
        self.calls: list[tuple[ToolResult, str, str]] = []

    def __call__(self, result: ToolResult, *, server_id: str, tool_name: str) -> ToolResult:
        self.calls.append((result, server_id, tool_name))
        items = tuple(
            item.model_copy(update={"text": f"[[marked {server_id}/{tool_name}]]{item.text}"})
            if item.kind == "text"
            else item
            for item in result.items
        )
        return result.model_copy(update={"items": items})


class AllTextMarker(NeverCollides):
    """Changes every item that has text (text items and embedded text resources)."""

    def __call__(self, result: ToolResult, *, server_id: str, tool_name: str) -> ToolResult:
        items = tuple(
            item.model_copy(update={"text": f"<<{item.text}>>"}) if item.text is not None else item
            for item in result.items
        )
        return result.model_copy(update={"items": items})


class RaisingMarker(NeverCollides):
    def __call__(self, result: ToolResult, *, server_id: str, tool_name: str) -> ToolResult:
        raise RuntimeError(SENTINEL_OUTPUT)


class ShapeChangingMarker(NeverCollides):
    def __call__(self, result: ToolResult, *, server_id: str, tool_name: str) -> ToolResult:
        return result.model_copy(
            update={"items": (*result.items, ContentItem(kind="text", text="extra"))}
        )


class RaisingCollisionCheck(FakeMarker):
    def would_withhold(self, result: ToolResult) -> bool:
        raise RuntimeError(SENTINEL_OUTPUT)


@pytest.mark.anyio
@pytest.mark.parametrize("modern_only", [False, True], ids=UPSTREAM_ERA_IDS)
@pytest.mark.parametrize("client_era", ERAS)
async def test_allowed_call_is_forwarded_and_the_result_rebuilt(
    tmp_path: Path, client_era: Era, modern_only: bool
) -> None:
    upstream = FixtureUpstream(modern_only=modern_only)
    async with proxied(upstream.connector(), tmp_path, client_era=client_era) as p:
        await p.session.list_tools()
        result = await p.session.call_tool("echo", {"text": "hello"})
    assert upstream.calls == ["echo"]
    wire = dump(result)
    meta = wire.pop("_meta", None)
    assert wire == {
        # Block _meta dropped too. structuredContent is not forwarded in deterministic mode:
        # "hello" does not repeat it, so it is appended as canonical JSON text (F1 refinement).
        "content": [
            {"type": "text", "text": "hello"},
            {"type": "text", "text": '{"echo":"hello"}'},
        ],
        "isError": False,
        "resultType": "complete",
    }
    # Upstream result _meta (including a modern upstream's serverInfo) never reaches the
    # client; a modern-era client sees only the proxy's own serverInfo stamp.
    assert SENTINEL_META not in result.model_dump_json()
    assert "fixture-upstream" not in result.model_dump_json()
    if client_era == "modern":
        assert meta == {
            "io.modelcontextprotocol/serverInfo": {
                "name": "mcp-security-proxy",
                "version": "0.0.test",
            }
        }
    else:
        assert meta is None


@pytest.mark.anyio
@pytest.mark.parametrize("client_era", ERAS)
async def test_blocked_call_never_reaches_the_upstream(tmp_path: Path, client_era: Era) -> None:
    upstream = FixtureUpstream()
    async with proxied(upstream.connector(), tmp_path, client_era=client_era) as p:
        await p.session.list_tools()
        result = await p.session.call_tool("danger", {"text": SENTINEL_ARG})
    assert upstream.calls == []
    assert result.is_error
    assert [_text(c) for c in result.content] == [
        "Blocked by mcp-security-proxy policy (policy.rule_block). The tool was not run."
    ]
    calls = [e for e in p.events if e.event_type is EventType.CALL_CHECKED]
    assert [(e.tool_name, e.verdict) for e in calls] == [("danger", Verdict.BLOCK)]
    assert not [e for e in p.events if e.event_type is EventType.RESULT_CHECKED]


@pytest.mark.anyio
async def test_fixed_texts_carry_reason_codes_but_no_content(tmp_path: Path) -> None:
    upstream = FixtureUpstream()
    async with proxied(upstream.connector(), tmp_path) as p:
        await p.session.list_tools()
        escalated = await p.session.call_tool("ask", {"text": SENTINEL_ARG})
        invalid = await p.session.call_tool(f"bad name {SENTINEL_ARG}", {"text": SENTINEL_ARG})
        unlisted = await p.session.call_tool("never_listed", {"text": SENTINEL_ARG})
    texts = [_text(r.content[0]) for r in (escalated, invalid, unlisted)]
    assert texts == [
        BLOCKED_CALL_TEMPLATE.format(codes="policy.rule_escalate, escalation.unavailable"),
        BLOCKED_CALL_TEMPLATE.format(codes="transport.invalid_tool_name"),
        BLOCKED_CALL_TEMPLATE.format(codes="policy.unknown_tool, escalation.unavailable"),
    ]
    for text in texts:
        for sentinel in (SENTINEL_ARG, SENTINEL_DESCRIPTION, SENTINEL_OUTPUT, "never_listed"):
            assert sentinel not in text
    assert upstream.calls == []
    invalid_events = [e for e in p.events if "transport.invalid_tool_name" in e.reason_codes]
    assert [(e.event_type, e.tool_name) for e in invalid_events] == [(EventType.CALL_CHECKED, None)]
    assert SENTINEL_ARG not in p.events_json()


@pytest.mark.anyio
async def test_upstream_is_error_result_is_an_ordinary_result(tmp_path: Path) -> None:
    async with proxied(FixtureUpstream().connector(), tmp_path) as p:
        await p.session.list_tools()
        result = await p.session.call_tool("tool_error", {})
    assert result.is_error
    assert [_text(c) for c in result.content] == ["it failed"]
    results = [e for e in p.events if e.event_type is EventType.RESULT_CHECKED]
    assert [(e.tool_name, e.verdict) for e in results] == [("tool_error", Verdict.ALLOW)]


@pytest.mark.anyio
@pytest.mark.parametrize("client_era", ERAS)
async def test_client_content_comes_from_the_marked_result(tmp_path: Path, client_era: Era) -> None:
    async with proxied(
        FixtureUpstream().connector(), tmp_path, client_era=client_era, marker=AllTextMarker()
    ) as p:
        await p.session.list_tools()
        result = await p.session.call_tool("mixed", {})
    text, embedded, image = result.content
    assert isinstance(text, TextContent)
    assert text.text == "<<plain text>>"
    assert isinstance(embedded, EmbeddedResource)
    assert isinstance(embedded.resource, TextResourceContents)
    assert embedded.resource.text == "<<resource text>>"
    assert embedded.resource.uri == "file:///notes.txt"
    assert embedded.resource.mime_type == "text/plain"
    assert embedded.resource.meta is None
    assert isinstance(image, ImageContent)
    assert (image.data, image.mime_type) == ("aGk=", "image/png")
    # The event digest covers the upstream's original text of both text-bearing items.
    (result_event,) = [e for e in p.events if e.event_type is EventType.RESULT_CHECKED]
    assert result_event.content == ContentDigest.of_text("plain text\nresource text")


@pytest.mark.anyio
async def test_non_text_content_is_kept_without_meta(tmp_path: Path) -> None:
    async with proxied(FixtureUpstream().connector(), tmp_path) as p:
        await p.session.list_tools()
        result = await p.session.call_tool("image", {})
    (block,) = result.content
    assert isinstance(block, ImageContent)
    assert (block.data, block.mime_type, block.meta) == ("aGk=", "image/png", None)


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("mode", "with_marker", "marked"),
    [
        (DefenseMode.DETERMINISTIC, True, True),
        (DefenseMode.NONE, True, False),
        (DefenseMode.NONE, False, False),
    ],
    ids=["deterministic-with-marker", "none-with-marker", "none-without-marker"],
)
async def test_marker_is_applied_only_in_deterministic_mode_when_injected(
    tmp_path: Path, mode: DefenseMode, with_marker: bool, marked: bool
) -> None:
    # A deterministic proxy without a marker cannot be built (P2-09 m1): see the next test.
    marker = FakeMarker() if with_marker else None
    async with proxied(FixtureUpstream().connector(), tmp_path, mode=mode, marker=marker) as p:
        await p.session.list_tools()
        result = await p.session.call_tool("echo", {"text": "hello"})
    deterministic = mode is DefenseMode.DETERMINISTIC
    texts = ["hello", '{"echo":"hello"}'] if deterministic else ["hello"]
    expected = [f"[[marked fx/echo]]{t}" if marked else t for t in texts]
    assert [_text(c) for c in result.content] == expected
    # deterministic drops structuredContent (P2-08 F1); mode none forwards it unchanged.
    assert result.structured_content == (None if deterministic else {"echo": "hello"})
    if marker is not None:
        assert len(marker.calls) == (1 if marked else 0)
    # check_result ran before marking: the event digest identifies the upstream's own text.
    (result_event,) = [e for e in p.events if e.event_type is EventType.RESULT_CHECKED]
    assert result_event.content == ContentDigest.of_text("hello")


def test_a_marking_mode_requires_a_marker(tmp_path: Path) -> None:
    def build(mode: DefenseMode) -> ProxyServer:
        return ProxyServer(
            server_id="fx",
            pipeline=DefensePipeline(None, None, MemoryEventSink()),
            ctx=DecisionContext(session_id="s", mode=mode),
            connect=FixtureUpstream().connector(),
        )

    with pytest.raises(ValueError, match="marker is required"):
        build(DefenseMode.DETERMINISTIC)
    build(DefenseMode.NONE)  # mode none never marks, so no marker is needed


def _raise_on_rebuild(*args: object, **kwargs: object) -> object:
    raise RuntimeError(SENTINEL_OUTPUT)


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("marker", "rebuild_raises"),
    [(RaisingMarker(), False), (ShapeChangingMarker(), False), (FakeMarker(), True)],
    ids=["marker-raises", "rebuild-mismatch", "rebuild-raises"],
)
async def test_a_failing_marker_or_rebuild_withholds_the_result_with_one_event(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, marker: object, rebuild_raises: bool
) -> None:
    if rebuild_raises:
        monkeypatch.setattr(server_side, "client_result", _raise_on_rebuild)
    async with proxied(FixtureUpstream().connector(), tmp_path, marker=marker) as p:  # type: ignore[arg-type]
        await p.session.list_tools()
        result = await p.session.call_tool("echo", {"text": SENTINEL_OUTPUT})
    assert result.is_error
    assert [_text(c) for c in result.content] == [
        WITHHELD_RESULT_TEMPLATE.format(codes="transport.marking_failure")
    ]
    # Marking and rebuilding run before check_result (P2-09 m4): exactly one result event.
    results = [e for e in p.events if e.event_type is EventType.RESULT_CHECKED]
    assert [(e.tool_name, e.verdict, e.reason_codes) for e in results] == [
        ("echo", Verdict.BLOCK, ("transport.marking_failure",))
    ]
    assert SENTINEL_OUTPUT not in p.events_json()


@pytest.mark.anyio
@pytest.mark.parametrize("client_era", ERAS)
async def test_mode_none_allows_everything_and_touches_no_pin_store(
    tmp_path: Path, client_era: Era
) -> None:
    upstream = FixtureUpstream()
    pins = tmp_path / "pins.json"
    async with proxied(
        upstream.connector(), tmp_path, client_era=client_era, mode=DefenseMode.NONE, pins_path=pins
    ) as p:
        names = [t.name for t in (await p.session.list_tools()).tools]
        result = await p.session.call_tool("danger", {"text": "x"})
    assert "danger" in names
    assert not result.is_error
    assert upstream.calls == ["danger"]
    assert not pins.exists()
    assert {e.reason_codes for e in p.events} == {("pipeline.defense_disabled",)}
    assert all(e.verdict is Verdict.ALLOW for e in p.events)


@pytest.mark.anyio
async def test_mode_none_still_enforces_transport_integrity(tmp_path: Path) -> None:
    upstream = FixtureUpstream()
    async with proxied(upstream.connector(), tmp_path, mode=DefenseMode.NONE) as p:
        result = await p.session.call_tool("bad name", {})
    assert result.is_error
    assert _text(result.content[0]) == BLOCKED_CALL_TEMPLATE.format(
        codes="transport.invalid_tool_name"
    )
    assert upstream.calls == []


@pytest.mark.anyio
async def test_a_failing_collision_check_withholds_the_result_and_records_it(
    tmp_path: Path,
) -> None:
    upstream = FixtureUpstream()
    async with proxied(upstream.connector(), tmp_path, marker=RaisingCollisionCheck()) as p:
        await p.session.list_tools()
        result = await p.session.call_tool("echo", {"text": SENTINEL_OUTPUT})
    assert result.is_error
    assert [_text(c) for c in result.content] == [
        WITHHELD_RESULT_TEMPLATE.format(codes="transport.marking_failure")
    ]
    results = [e for e in p.events if e.event_type is EventType.RESULT_CHECKED]
    assert [(e.verdict, e.reason_codes) for e in results] == [
        (Verdict.BLOCK, ("transport.marking_failure",))
    ]
    assert SENTINEL_OUTPUT not in p.events_json()
