"""E2-F1 and E2-F2: a call never waits on an upstream that is gone or that sent a dropped line."""

from __future__ import annotations

import anyio
import mcp_types as types
import pytest
from pydantic import TypeAdapter, ValidationError

from mcp_security_proxy.transport.upstream import (
    STARTUP_TIMEOUT_SECONDS,
    Upstream,
    UpstreamError,
    _is_too_deep,
)


async def _noop() -> None:
    return None


def _upstream() -> Upstream:
    return Upstream(
        connect=lambda: None,  # type: ignore[arg-type,return-value]
        on_tools_changed=_noop,
        client_info=types.Implementation(name="t", version="0"),
        startup_timeout=STARTUP_TIMEOUT_SECONDS,
    )


def _validation_error(text: str) -> ValidationError:
    with pytest.raises(ValidationError) as caught:
        TypeAdapter(dict[str, object]).validate_json(text)
    return caught.value


def test_recursion_limit_is_too_deep_and_other_errors_are_not() -> None:
    assert _is_too_deep(_validation_error("[" * 100_000))
    assert not _is_too_deep(_validation_error("not json"))
    assert not _is_too_deep(RuntimeError("recursion limit"))


@pytest.mark.anyio
async def test_a_pending_call_fails_when_the_upstream_goes_away() -> None:
    upstream = _upstream()

    async def never() -> types.CallToolResult:
        await anyio.sleep_forever()
        raise AssertionError

    async def drop() -> None:
        await anyio.sleep(0.05)
        upstream._mark_gone("test")

    async with anyio.create_task_group() as task_group:
        task_group.start_soon(drop)
        with anyio.fail_after(5), pytest.raises(UpstreamError):
            await upstream._until_gone(never())
