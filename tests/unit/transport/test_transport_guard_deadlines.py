"""R2 receive-time deadlines bound readiness, upstream execution and skipped inference."""

import time

import anyio
import mcp_types as types
import pytest
from test_transport_guard import FixedUpstream, assert_delivery_digest, events
from transport_harness import proxied

from mcp_security_proxy.core import (
    ContentDigest,
    DefenseMode,
    EventType,
    GuardSettings,
    InspectionStatus,
    SourceExemption,
)
from mcp_security_proxy.guard import StubGuard
from mcp_security_proxy.transport.mapping import GUARD_UNAVAILABLE_MESSAGE


@pytest.mark.anyio
async def test_upstream_readiness_is_bounded_before_authorization(tmp_path, monkeypatch):
    upstream = FixedUpstream()
    async with proxied(
        upstream.connector(),
        tmp_path,
        mode=DefenseMode.ALWAYS,
        guard_settings=GuardSettings(request_deadline_s=0.04, delivery_margin_s=0),
    ) as p:
        await p.session.list_tools()

        async def slow_prepare():
            await anyio.sleep(1)

        monkeypatch.setattr(p.proxy.upstream, "prepare_call", slow_prepare)
        started = time.monotonic()
        with anyio.fail_after(1):
            result = await p.session.call_tool("echo", {})
        assert time.monotonic() - started < 0.4
        assert not upstream.calls
        assert not events(p)  # no upstream dispatch: one call denial, no fabricated result
        calls = [e for e in p.events if e.event_type is EventType.CALL_CHECKED]
        assert len(calls) == 1
        assert calls[0].reason_codes == ("guard.deadline",)
        assert calls[0].delivered_content == ContentDigest.of_text(GUARD_UNAVAILABLE_MESSAGE)
        assert result.content == [types.TextContent(text=GUARD_UNAVAILABLE_MESSAGE)]


@pytest.mark.anyio
@pytest.mark.parametrize("prepare_delay", [0, 0.025])
async def test_upstream_wait_uses_only_the_budget_left_after_readiness(
    tmp_path, monkeypatch, prepare_delay
):
    upstream = FixedUpstream(delay=1)
    async with proxied(
        upstream.connector(),
        tmp_path,
        mode=DefenseMode.ALWAYS,
        guard_settings=GuardSettings(request_deadline_s=0.05, delivery_margin_s=0),
    ) as p:
        await p.session.list_tools()
        prepare = p.proxy.upstream.prepare_call
        received = []
        prepare_started = []
        original_check = p.proxy._pipeline.check_call

        async def slow_prepare():
            prepare_started.append(time.monotonic())
            await anyio.sleep(prepare_delay)
            await prepare()

        async def check(*args, **kwargs):
            received.append(kwargs["received_at"])
            assert kwargs["received_at"] <= prepare_started[0]
            return await original_check(*args, **kwargs)

        monkeypatch.setattr(p.proxy.upstream, "prepare_call", slow_prepare)
        monkeypatch.setattr(p.proxy._pipeline, "check_call", check)
        started = time.monotonic()
        with anyio.fail_after(1):
            result = await p.session.call_tool("echo", {})
        assert time.monotonic() - started < 0.4
        assert len(received) == 1
        assert upstream.calls == ["echo"]  # sent calls cannot be recalled
        assert len(events(p)) == 1
        assert events(p)[0].reason_codes == ("guard.deadline",)
        assert_delivery_digest(p, result)
        assert not p.proxy._pipeline._pending_calls
        await anyio.sleep(0.03)
        assert len(events(p)) == 1  # no late event or second release


@pytest.mark.anyio
@pytest.mark.parametrize("kind", ["cache", "no_text", "exempt"])
async def test_non_yielding_late_upstream_result_cannot_bypass_release_deadline(
    tmp_path, monkeypatch, kind
):
    mode = DefenseMode.ADAPTIVE if kind == "exempt" else DefenseMode.ALWAYS
    upstream = FixedUpstream(
        content=[{"type": "image", "data": "aGVsbG8=", "mimeType": "image/png"}]
        if kind == "no_text"
        else None
    )
    guard = StubGuard()
    async with proxied(
        upstream.connector(),
        tmp_path,
        mode=mode,
        guard=guard,
        guard_settings=GuardSettings(
            request_deadline_s=0.5,  # the first call must fit on a loaded machine
            delivery_margin_s=0,
            source_exemptions=(SourceExemption(server_id="fx"),) if kind == "exempt" else (),
        ),
    ) as p:
        await p.session.list_tools()
        await p.session.list_tools()  # the latest listing trust is now pinned
        first = await p.session.call_tool("echo", {})
        assert not first.is_error
        expected = InspectionStatus.INSPECTED if kind == "cache" else InspectionStatus.NOT_INSPECTED
        assert events(p)[0].inspection is expected
        invocations = len(guard.calls)

        async def late(*args, **kwargs):
            # A non-cooperative upstream can finish without an async cancellation checkpoint.
            # The pipeline must still reject its late result on every release path.
            time.sleep(0.6)
            return types.CallToolResult.model_validate({"content": upstream.content})

        monkeypatch.setattr(p.proxy.upstream, "call_tool", late)
        result = await p.session.call_tool("echo", {})
        assert result.is_error
        assert len(events(p)) == 2
        assert "guard.deadline" in events(p)[-1].reason_codes
        assert events(p)[-1].guard_invocations == 0
        assert len(guard.calls) == invocations
        assert_delivery_digest(p, result)


@pytest.mark.anyio
@pytest.mark.parametrize("mode", [DefenseMode.NONE, DefenseMode.DETERMINISTIC])
async def test_request_budget_does_not_change_non_guard_modes(tmp_path, mode):
    async with proxied(
        FixedUpstream(delay=0.04).connector(),
        tmp_path,
        mode=mode,
        guard_settings=GuardSettings(request_deadline_s=0.01, delivery_margin_s=0),
    ) as p:
        await p.session.list_tools()
        result = await p.session.call_tool("echo", {})
        assert not result.is_error
        assert len(events(p)) == 1
        assert "guard.deadline" not in events(p)[0].reason_codes
