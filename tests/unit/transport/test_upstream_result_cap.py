"""E2-F3: an upstream result over ``max_result_bytes`` is refused; the session carries on."""

from __future__ import annotations

from typing import Any

import anyio
import mcp_types as types
import pytest
from mcp.shared.message import SessionMessage
from pydantic import ValidationError

from mcp_security_proxy.core import DEFAULT_MAX_RESULT_BYTES, MAX_RESULT_BYTES_LIMIT
from mcp_security_proxy.policy.model import PolicyDefaults
from mcp_security_proxy.transport.upstream import _EofSignallingStream, _payload_bytes

CAP = 4 * 1024 * 1024


def _response(request_id: int, text: str) -> SessionMessage:
    result = {"content": [{"type": "text", "text": text}]}
    return SessionMessage(types.JSONRPCResponse(jsonrpc="2.0", id=request_id, result=result))


async def _through(message: SessionMessage | Exception, cap: int = CAP) -> Any:
    sender, receiver = anyio.create_memory_object_stream[SessionMessage | Exception](1)
    stream = _EofSignallingStream(receiver, anyio.Event(), cap)
    async with sender, receiver:
        await sender.send(message)
        return await stream.receive()


@pytest.mark.anyio
async def test_a_result_just_under_the_cap_passes_unchanged() -> None:
    message = _response(1, "x" * 3_900_000)
    assert await _through(message) is message


@pytest.mark.anyio
async def test_a_result_over_the_cap_becomes_an_error_for_the_same_request() -> None:
    refused = await _through(_response(7, "x" * (20 * 1024 * 1024)))
    assert isinstance(refused.message, types.JSONRPCError)
    assert refused.message.id == 7
    assert refused.message.error.code == types.INTERNAL_ERROR
    assert "x" not in refused.message.error.message  # no upstream text


@pytest.mark.anyio
async def test_multibyte_text_is_counted_in_bytes() -> None:
    # 1.5 M characters of 3 bytes each is 4.5 MB on the wire.
    refused = await _through(_response(2, "\u20ac" * 1_500_000))
    assert isinstance(refused.message, types.JSONRPCError)


@pytest.mark.anyio
async def test_text_split_over_many_items_still_counts() -> None:
    result = {"content": [{"type": "text", "text": "x" * 100_000}] * 50}
    message = SessionMessage(types.JSONRPCResponse(jsonrpc="2.0", id=3, result=result))
    refused = await _through(message)
    assert isinstance(refused.message, types.JSONRPCError)


@pytest.mark.anyio
async def test_other_messages_are_not_touched() -> None:
    error = SessionMessage(
        types.JSONRPCError(
            jsonrpc="2.0", id=1, error=types.ErrorData(code=types.INTERNAL_ERROR, message="x" * 9)
        )
    )
    assert await _through(error, cap=4) is error
    oops = ValueError("unreadable")
    assert await _through(oops, cap=4) is oops


def test_payload_size_survives_deep_nesting() -> None:
    value: Any = "x" * 10
    for _ in range(100_000):
        value = [value]
    assert _payload_bytes(value, CAP) == 100_000 * 3 + 13  # each list: separator + brackets


def test_payload_size_stops_once_past_the_limit() -> None:
    assert _payload_bytes(["x" * 100, "y" * 100], 50) > 50


def test_policy_default_and_bounds() -> None:
    assert PolicyDefaults().max_result_bytes == DEFAULT_MAX_RESULT_BYTES == CAP
    assert PolicyDefaults(max_result_bytes=MAX_RESULT_BYTES_LIMIT).max_result_bytes == (
        MAX_RESULT_BYTES_LIMIT
    )
    for bad in (0, -1, 1023, MAX_RESULT_BYTES_LIMIT + 1, True, 4.5, "4096"):
        with pytest.raises(ValidationError):
            PolicyDefaults(max_result_bytes=bad)  # type: ignore[arg-type]


def _structured(request_id: int, structured: Any) -> SessionMessage:
    result = {"content": [], "structuredContent": structured}
    return SessionMessage(types.JSONRPCResponse(jsonrpc="2.0", id=request_id, result=result))


@pytest.mark.anyio
@pytest.mark.parametrize(
    "filler",
    [1, 1.5, True, None, "", {}, []],
    ids=["int", "float", "bool", "null", "empty-str", "empty-dict", "empty-list"],
)
async def test_a_20_mb_array_of_non_text_values_is_refused(filler: Any) -> None:
    # 10 million items of at least 2 JSON bytes each: 20 MB or more on the wire.
    refused = await _through(_structured(4, [filler] * 10_000_000))
    assert isinstance(refused.message, types.JSONRPCError)
    assert refused.message.id == 4


@pytest.mark.anyio
async def test_a_small_array_of_numbers_passes() -> None:
    message = _structured(5, [1] * 100_000)
    assert await _through(message) is message


def test_every_node_counts_at_least_one_byte() -> None:
    assert _payload_bytes([{}, {}, {}], 10**9) >= 3
    assert _payload_bytes([], 10**9) >= 1
