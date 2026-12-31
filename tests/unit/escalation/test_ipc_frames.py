from __future__ import annotations

import struct

import pytest

from mcp_security_proxy.escalation.ipc_frames import MAX_FRAME, FrameError, encode, receive, send


class Channel:
    def __init__(self, data: bytes = b"", *, chunk: int = MAX_FRAME) -> None:
        self.data, self.chunk = data, chunk
        self.requests: list[int] = []
        self.deadlines: list[float] = []
        self.written = b""

    def read(self, size: int, *, deadline: float) -> bytes:
        self.requests.append(size)
        self.deadlines.append(deadline)
        result, self.data = self.data[: min(size, self.chunk)], self.data[min(size, self.chunk) :]
        return result

    def write(self, data: bytes, *, deadline: float) -> None:
        self.written += data
        self.deadlines.append(deadline)


@pytest.mark.parametrize("chunk", [1, 2, 3, 100])
def test_fragmented_roundtrip_and_shared_deadline(chunk: int) -> None:
    value = {"version": 2, "payload": {"control": "\x1b\n", "unicode": "Ã©"}}
    channel = Channel(encode(value), chunk=chunk)
    assert receive(channel, deadline=7) == value
    assert set(channel.deadlines) == {7}
    send(channel, value, deadline=9)
    assert channel.written == encode(value)
    assert channel.deadlines[-2:] == [9, 9]


@pytest.mark.parametrize("size", [0, MAX_FRAME + 1, 0xFFFFFFFF])
def test_oversize_rejected_before_payload_read(size: int) -> None:
    channel = Channel(struct.pack("!I", size))
    with pytest.raises(FrameError, match="size"):
        receive(channel, deadline=7)
    assert channel.requests == [4]


@pytest.mark.parametrize(
    "payload",
    [
        b"null",
        b"[]",
        b"1",
        b"{} garbage",
        b'{"x":NaN}',
        b'{"x":Infinity}',
        b'{"x":1e9999}',
        b'{"x":1,"x":2}',
        b'{"nested":{"x":1,"x":2}}',
        b"\xff",
        b'{"unclosed":',
        b"[" * 10000,
    ],
)
def test_invalid_payload_fixed_error(payload: bytes) -> None:
    channel = Channel(struct.pack("!I", len(payload)) + payload)
    with pytest.raises(FrameError) as error:
        receive(channel, deadline=7)
    assert "unclosed" not in str(error.value)


@pytest.mark.parametrize(
    ("data", "message"),
    [
        (b"", "Incomplete IPC frame"),
        (b"\0", "Incomplete IPC frame"),
        (b"\0\0\0\x05{}", "Invalid IPC JSON"),
    ],
)
def test_short_frames_denied(data: bytes, message: str) -> None:
    with pytest.raises(FrameError, match=message):
        receive(Channel(data), deadline=7)


def test_send_oversize_or_nonfinite_writes_nothing() -> None:
    for value in [{"x": "x" * MAX_FRAME}, {"x": float("inf")}]:
        channel = Channel()
        with pytest.raises(FrameError):
            send(channel, value, deadline=7)
        assert not channel.written
