"""ADR-0006 §1: the client-facing method allowlist, in both client eras."""

from __future__ import annotations

from pathlib import Path

import pytest
from mcp.shared.exceptions import MCPError
from mcp_types import METHOD_NOT_FOUND
from transport_harness import ERAS, Era, FixtureUpstream, proxied

from mcp_security_proxy.core import DecisionContext
from mcp_security_proxy.marking import new_marker
from mcp_security_proxy.pipeline import DefensePipeline
from mcp_security_proxy.telemetry import MemoryEventSink
from mcp_security_proxy.transport import (
    ALLOWED_CLIENT_NOTIFICATIONS,
    ALLOWED_REQUEST_METHODS,
    ProxyServer,
)

# Written out from ADR-0006 §1, independently of the module's constant.
ADR_0006_REQUESTS = {
    "initialize",
    "ping",
    "server/discover",
    "tools/list",
    "tools/call",
    "subscriptions/listen",
}
ADR_0006_CLIENT_NOTIFICATIONS = {"notifications/initialized", "notifications/cancelled"}


def _proxy() -> ProxyServer:
    return ProxyServer(
        server_id="fx",
        pipeline=DefensePipeline(None, None, MemoryEventSink()),
        ctx=DecisionContext(session_id="s"),
        connect=FixtureUpstream().connector(),
        marker=new_marker(),
    )


def test_registered_request_methods_equal_the_adr_allowlist() -> None:
    server = _proxy().build_server()
    # The SDK has no public enumeration of handlers; reading the table is the point of the
    # test: a new SDK default handler must fail the build instead of widening the surface.
    registered = set(server._request_handlers)
    # ``initialize`` is answered by the SDK runner, never a registered handler.
    assert "initialize" not in registered
    assert registered | {"initialize"} == ADR_0006_REQUESTS
    assert ALLOWED_REQUEST_METHODS == ADR_0006_REQUESTS


def test_no_client_notification_handlers_are_registered() -> None:
    server = _proxy().build_server()
    # ``notifications/initialized`` and ``notifications/cancelled`` are consumed by the SDK
    # runner and dispatcher; the proxy registers none of its own.
    assert server._notification_handlers == {}
    assert ALLOWED_CLIENT_NOTIFICATIONS == ADR_0006_CLIENT_NOTIFICATIONS


@pytest.mark.anyio
@pytest.mark.parametrize("client_era", ERAS)
async def test_unlisted_methods_return_method_not_found(tmp_path: Path, client_era: Era) -> None:
    async with proxied(FixtureUpstream().connector(), tmp_path, client_era=client_era) as p:
        for request in (
            p.session.list_resources,
            p.session.list_resource_templates,
            p.session.list_prompts,
        ):
            with pytest.raises(MCPError) as exc_info:
                await request()
            assert exc_info.value.code == METHOD_NOT_FOUND
        # The proxy still serves tools afterwards.
        assert (await p.session.list_tools()).tools
    assert p.exit_code == 0


@pytest.mark.anyio
@pytest.mark.parametrize("client_era", ERAS)
async def test_only_tools_capability_is_advertised(tmp_path: Path, client_era: Era) -> None:
    async with proxied(FixtureUpstream().connector(), tmp_path, client_era=client_era) as p:
        capabilities = p.session.server_capabilities
        info = p.session.server_info
    assert capabilities is not None
    assert capabilities.tools is not None
    assert capabilities.tools.list_changed is True
    assert capabilities.resources is None
    assert capabilities.prompts is None
    assert capabilities.logging is None
    assert capabilities.completions is None
    assert info is not None
    assert info.name == "mcp-security-proxy"
