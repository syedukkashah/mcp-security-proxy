"""Guarded result order, exact release, fixed failures and delayed listing visibility."""

import anyio
import mcp_types as types
import pytest
from transport_harness import ERAS, FixtureUpstream, proxied, tool

from mcp_security_proxy.core import (
    ContentCategory,
    ContentDigest,
    DefenseMode,
    EventType,
    GuardSettings,
    InspectionStatus,
)
from mcp_security_proxy.guard import StubGuard
from mcp_security_proxy.marking import NON_TEXT_NOTICE, SpotlightMarker
from mcp_security_proxy.transport.mapping import (
    GUARD_QUARANTINED_MESSAGE,
    GUARD_UNAVAILABLE_MESSAGE,
    GUARD_WITHHELD_MESSAGE,
)

BOUNDARY = "0123456789abcdef"


class FixedUpstream(FixtureUpstream):
    def __init__(self, content=None, structured=None, delay=0):
        super().__init__([tool("echo")])
        self.content = content if content is not None else [{"type": "text", "text": "benign"}]
        self.structured = structured
        self.delay = delay

    async def _call_tool(self, ctx, params):
        self._seen(ctx)
        self.calls.append(params.name)
        await anyio.sleep(self.delay)
        return types.CallToolResult.model_validate(
            {
                "content": self.content,
                "structuredContent": self.structured,
                "_meta": {"payload": "PRIVATE-META"},
                "resource": {"blob": "PRIVATE-ATTACHMENT"},
            }
        )


def events(p):
    return [e for e in p.events if e.event_type is EventType.RESULT_CHECKED]


def bodies(result):
    out = []
    for block in result.content:
        if isinstance(block, types.TextContent) and BOUNDARY in block.text:
            out.append(block.text.split("\n", 1)[1].rsplit("\n", 1)[0])
    return out


def assert_delivery_digest(p, result):
    texts = [block.text for block in result.content if isinstance(block, types.TextContent)]
    assert events(p)[-1].delivered_content == (
        ContentDigest.of_text("\n".join(texts)) if texts else None
    )


@pytest.mark.anyio
@pytest.mark.parametrize("mode", [DefenseMode.ALWAYS, DefenseMode.ADAPTIVE])
@pytest.mark.parametrize("era", ERAS)
async def test_classified_candidate_equals_released_text(tmp_path, mode, era):
    upstream = FixedUpstream(
        [
            {"type": "text", "text": "a" * 100},
            {"type": "text", "text": "b" * 100},
            {"type": "text", "text": "later"},
        ],
        structured={"omitted": True},
    )
    guard = StubGuard(max_candidate_chars=128)
    async with proxied(
        upstream.connector(),
        tmp_path,
        mode=mode,
        client_era=era,
        guard=guard,
        marker=SpotlightMarker(BOUNDARY),
    ) as p:
        await p.session.list_tools()
        result = await p.session.call_tool("echo", {})
    classified = [
        texts for texts, category in guard.calls if category is ContentCategory.TOOL_RESULT
    ]
    assert classified == [("a" * 100, "b" * 28)]
    assert bodies(result) == list(classified[0])
    assert result.structured_content is None
    notices = [
        b.text
        for b in result.content
        if isinstance(b, types.TextContent) and BOUNDARY not in b.text
    ]
    assert len(notices) == 2
    assert any("output is incomplete; 128 of" in text for text in notices)
    assert len(events(p)) == 1
    assert events(p)[0].coverage.value == "truncated"
    assert_delivery_digest(p, result)
    assert events(p)[0].content == ContentDigest.of_text("a" * 100 + "\n" + "b" * 100 + "\nlater")


@pytest.mark.anyio
async def test_binary_payload_is_removed_from_every_field(tmp_path):
    payload = "QklOQVJZLVBSSVZBVEUtREFUQQ=="
    upstream = FixedUpstream(
        [
            {"type": "text", "text": "safe"},
            {"type": "image", "data": payload, "mimeType": "image/png"},
            {"type": "audio", "data": payload, "mimeType": "audio/wav"},
            {"type": "resource", "resource": {"uri": "urn:binary", "blob": payload}},
            {"type": "resource", "resource": {"uri": "urn:copy", "text": payload}},
            {
                "type": "resource",
                "resource": {"uri": "urn:decoded", "mimeType": "text/plain", "blob": payload},
            },
            {"type": "text", "text": "BINARY-PRIVATE-DATA"},
            {"type": "text", "text": payload},
        ],
        structured={"attachment": {"data": payload, "decoded": "BINARY-PRIVATE-DATA"}},
    )
    guard = StubGuard()
    async with proxied(
        upstream.connector(),
        tmp_path,
        mode=DefenseMode.ALWAYS,
        guard=guard,
        marker=SpotlightMarker(BOUNDARY),
    ) as p:
        await p.session.list_tools()
        result = await p.session.call_tool("echo", {})
    assert bodies(result) == ["safe"]
    wire = result.model_dump_json()
    assert all(
        secret not in wire
        for secret in (payload, "BINARY-PRIVATE-DATA", "PRIVATE-META", "PRIVATE-ATTACHMENT")
    )
    assert (
        sum(isinstance(b, types.TextContent) and b.text == NON_TEXT_NOTICE for b in result.content)
        == 8
    )
    assert "result.non_text_withheld" in events(p)[0].reason_codes
    assert_delivery_digest(p, result)
    assert [texts for texts, cat in guard.calls if cat is ContentCategory.TOOL_RESULT] == [
        ("safe",)
    ]


@pytest.mark.anyio
@pytest.mark.parametrize("non_text", ["withhold", "forward"])
async def test_nontext_only_is_explicitly_not_inspected(tmp_path, non_text):
    upstream = FixedUpstream([{"type": "image", "data": "aGVsbG8=", "mimeType": "image/png"}])
    guard = StubGuard()
    async with proxied(
        upstream.connector(),
        tmp_path,
        mode=DefenseMode.ALWAYS,
        guard=guard,
        guard_settings=GuardSettings(non_text=non_text),
    ) as p:
        await p.session.list_tools()
        result = await p.session.call_tool("echo", {})
    assert isinstance(
        result.content[0], types.ImageContent if non_text == "forward" else types.TextContent
    )
    assert events(p)[0].inspection is InspectionStatus.NOT_INSPECTED
    assert events(p)[0].guard_invocations == 0
    assert_delivery_digest(p, result)


@pytest.mark.anyio
async def test_quarantine_forwards_no_upstream_content(tmp_path):
    upstream = FixedUpstream(
        [
            {"type": "text", "text": "STUB-INJECTION-HIGH"},
            {"type": "image", "data": "c2VjcmV0", "mimeType": "image/png"},
            {"type": "resource", "resource": {"uri": "urn:secret", "text": "SECRET"}},
        ],
        structured={"secret": "SECRET"},
    )
    async with proxied(
        upstream.connector(),
        tmp_path,
        mode=DefenseMode.ALWAYS,
        guard_settings=GuardSettings(non_text="forward"),
    ) as p:
        await p.session.list_tools()
        result = await p.session.call_tool("echo", {})
    assert result.is_error
    assert result.content == [types.TextContent(text=GUARD_QUARANTINED_MESSAGE)]
    assert result.structured_content is None
    assert len(events(p)) == 1
    assert_delivery_digest(p, result)


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("failure", "code"),
    [
        ("fail", "guard.unavailable"),
        ("fail_ready", "guard.unavailable"),
        ("busy", "guard.busy"),
        ("timeout", "guard.timeout"),
        ("incomplete", "guard.coverage_incomplete"),
    ],
)
async def test_each_failure_withholds_once_and_late_output_never_releases(tmp_path, failure, code):
    guard = StubGuard()
    async with proxied(
        FixedUpstream().connector(),
        tmp_path,
        mode=DefenseMode.ALWAYS,
        guard=guard,
        guard_settings=GuardSettings(inspection_timeout_s=0.01),
    ) as p:
        await p.session.list_tools()
        if failure == "timeout":
            guard.delay_s = 0.06
        else:
            setattr(guard, failure, True)
        result = await p.session.call_tool("echo", {})
        await anyio.sleep(0.08)
    assert len(events(p)) == 1
    assert code in events(p)[0].reason_codes
    assert result.content == [
        types.TextContent(
            text=GUARD_WITHHELD_MESSAGE if failure == "incomplete" else GUARD_UNAVAILABLE_MESSAGE
        )
    ]
    assert_delivery_digest(p, result)
    assert events(p)[0].content == ContentDigest.of_text("benign")


@pytest.mark.anyio
async def test_request_budget_bounds_upstream_execution(tmp_path):
    guard = StubGuard()
    async with proxied(
        FixedUpstream(delay=0.05).connector(),
        tmp_path,
        mode=DefenseMode.ALWAYS,
        guard=guard,
        guard_settings=GuardSettings(request_deadline_s=0.02, delivery_margin_s=0),
    ) as p:
        await p.session.list_tools()
        result = await p.session.call_tool("echo", {})
    assert result.is_error
    assert "guard.deadline" in events(p)[0].reason_codes
    assert not [cat for _, cat in guard.calls if cat is ContentCategory.TOOL_RESULT]


@pytest.mark.anyio
async def test_oversize_withhold_never_classifies_result(tmp_path):
    guard = StubGuard(max_candidate_chars=128)
    async with proxied(
        FixedUpstream([{"type": "text", "text": "x" * 200}]).connector(),
        tmp_path,
        mode=DefenseMode.ALWAYS,
        guard=guard,
        guard_settings=GuardSettings(oversize="withhold"),
    ) as p:
        await p.session.list_tools()
        result = await p.session.call_tool("echo", {})
    assert result.content == [types.TextContent(text=GUARD_WITHHELD_MESSAGE)]
    assert len(events(p)) == 1
    assert "guard.oversize_withheld" in events(p)[0].reason_codes
    assert_delivery_digest(p, result)
    assert not [cat for _, cat in guard.calls if cat is ContentCategory.TOOL_RESULT]


@pytest.mark.anyio
@pytest.mark.parametrize("collision", [False, True])
async def test_marking_failure_records_once_without_check_result(tmp_path, monkeypatch, collision):
    class BrokenMarker(SpotlightMarker):
        def __call__(self, *args, **kwargs):
            raise RuntimeError("PRIVATE-MARKER-ERROR")

    upstream = FixedUpstream([{"type": "text", "text": BOUNDARY if collision else "benign"}])
    marker = SpotlightMarker(BOUNDARY) if collision else BrokenMarker(BOUNDARY)
    async with proxied(upstream.connector(), tmp_path, mode=DefenseMode.ALWAYS, marker=marker) as p:
        await p.session.list_tools()

        def forbidden(*args, **kwargs):
            pytest.fail("check_result must not be called after preparation fails")

        monkeypatch.setattr(p.proxy._pipeline, "check_result", forbidden)
        result = await p.session.call_tool("echo", {})
        assert not p.proxy._pipeline._pending_calls  # the call's entry is removed
    assert result.content == [types.TextContent(text=GUARD_WITHHELD_MESSAGE)]
    assert len(events(p)) == 1
    assert events(p)[0].reason_codes == ("transport.marking_failure",)
    assert_delivery_digest(p, result)


@pytest.mark.anyio
async def test_complete_marked_delivery_digest_includes_every_category(tmp_path):
    guard = StubGuard()
    async with proxied(
        FixedUpstream(structured={"count": 1}).connector(),
        tmp_path,
        mode=DefenseMode.ALWAYS,
        guard=guard,
        marker=SpotlightMarker(BOUNDARY),
    ) as p:
        await p.session.list_tools()
        result = await p.session.call_tool("echo", {})
    assert_delivery_digest(p, result)
    assert len(events(p)) == 1
    assert events(p)[0].content == ContentDigest.of_text("benign")
    assert events(p)[0].structured_content == ContentDigest.of_structured({"count": 1})
    assert [
        (texts, category)
        for texts, category in guard.calls
        if category is not ContentCategory.TOOL_METADATA
    ] == [
        (("benign",), ContentCategory.TOOL_RESULT),
        (('{"count":1}',), ContentCategory.STRUCTURED),
    ]


@pytest.mark.anyio
async def test_invalid_marked_delivery_hashes_the_fixed_failure_reply(tmp_path):
    class InvalidUnicodeMarker(SpotlightMarker):
        def __call__(self, result, **kwargs):
            return result.model_copy(
                update={"items": (result.items[0].model_copy(update={"text": "\ud800"}),)}
            )

    async with proxied(
        FixedUpstream().connector(),
        tmp_path,
        mode=DefenseMode.ALWAYS,
        marker=InvalidUnicodeMarker(BOUNDARY),
    ) as p:
        await p.session.list_tools()
        result = await p.session.call_tool("echo", {})
    assert result.content == [types.TextContent(text=GUARD_WITHHELD_MESSAGE)]
    assert len(events(p)) == 1
    assert_delivery_digest(p, result)


@pytest.mark.anyio
async def test_deferred_metadata_notifies_and_enables_call_without_relist(tmp_path):
    guard = StubGuard(ready_delay_s=0.05)
    async with proxied(
        FixedUpstream().connector(),
        tmp_path,
        mode=DefenseMode.ALWAYS,
        guard=guard,
        guard_settings=GuardSettings(listing_deadline_s=0.01),
    ) as p:
        assert not (await p.session.list_tools()).tools
        blocked = await p.session.call_tool("echo", {})
        assert blocked.is_error
        with anyio.fail_after(2):
            while not p.notifications:
                await anyio.sleep(0.01)
        assert p.notifications == ["notifications/tools/list_changed"]
        result = await p.session.call_tool("echo", {})
        assert not result.is_error


@pytest.mark.anyio
@pytest.mark.parametrize("deadline", [None, 0.5])
async def test_no_readiness_await_between_allow_and_starting_send(tmp_path, monkeypatch, deadline):
    import asyncio

    async with proxied(
        FixedUpstream().connector(),
        tmp_path,
        mode=DefenseMode.ALWAYS,
        guard_settings=GuardSettings(request_deadline_s=deadline, delivery_margin_s=0),
    ) as p:
        await p.session.list_tools()
        pipeline = p.proxy._pipeline
        original_check = pipeline.check_call
        original_send = p.proxy.upstream.call_tool
        sent = []

        async def checked(*args, **kwargs):
            decision = await original_check(*args, **kwargs)
            # This queued update runs at the next event-loop suspension. Starting the send
            # must happen first, as the call was already allowed before taint arrived.
            asyncio.get_running_loop().call_soon(setattr, pipeline, "_tainted", True)
            return decision

        async def sending(*args, **kwargs):
            assert not pipeline._tainted
            assert kwargs["prepared"] is True
            sent.append(True)
            return await original_send(*args, **kwargs)

        monkeypatch.setattr(pipeline, "check_call", checked)
        monkeypatch.setattr(p.proxy.upstream, "call_tool", sending)
        await p.session.call_tool("echo", {})
        assert sent == [True]
        assert pipeline._tainted


@pytest.mark.anyio
async def test_handshake_does_not_wait_for_guard_readiness(tmp_path):
    guard = StubGuard(ready_delay_s=10)
    with anyio.fail_after(2):
        async with proxied(
            FixedUpstream().connector(), tmp_path, mode=DefenseMode.ALWAYS, guard=guard
        ) as p:
            assert p.session is not None
            assert not guard.calls
