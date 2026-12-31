"""Bounded UTF-8 JSON framing for ADR-0012 v2 terminal approval IPC. Never uses pickle."""

from __future__ import annotations

import json
import math
import struct
from typing import Protocol

MAX_FRAME = 1 << 20


class ByteChannel(Protocol):
    def read(self, size: int, *, deadline: float) -> bytes: ...
    def write(self, data: bytes, *, deadline: float) -> None: ...


class FrameError(ValueError):
    """Fixed failure; never include credentials or untrusted payloads in errors."""


def encode(value: dict[str, object]) -> bytes:
    try:
        payload = json.dumps(
            value, ensure_ascii=True, allow_nan=False, separators=(",", ":")
        ).encode("utf-8")
    except (ValueError, TypeError, RecursionError):
        raise FrameError("Invalid IPC JSON") from None
    if not 0 < len(payload) <= MAX_FRAME:
        raise FrameError("IPC frame size")
    return struct.pack("!I", len(payload)) + payload


def _object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    value: dict[str, object] = {}
    for key, item in pairs:
        if key in value:
            raise FrameError("Duplicate IPC JSON key")
        value[key] = item
    return value


def _constant(value: str) -> object:
    raise FrameError("Invalid IPC JSON number")


def _float(value: str) -> float:
    number = float(value)
    if not math.isfinite(number):
        raise FrameError("Invalid IPC JSON number")
    return number


def receive(channel: ByteChannel, *, deadline: float) -> dict[str, object]:
    def exact(size: int) -> bytes:
        data = bytearray()
        while len(data) < size:
            part = channel.read(size - len(data), deadline=deadline)
            if not part or len(part) > size - len(data):
                raise FrameError("Incomplete IPC frame")
            data.extend(part)
        return bytes(data)

    size = struct.unpack("!I", exact(4))[0]
    if not 0 < size <= MAX_FRAME:
        raise FrameError("IPC frame size")  # before payload allocation/read
    try:
        payload = exact(size)
    except (ValueError, RecursionError):
        raise FrameError("Invalid IPC JSON") from None
    return decode(payload)


def decode(payload: bytes) -> dict[str, object]:
    """One frame's payload as a strict JSON object, within ``MAX_FRAME``."""
    if not 0 < len(payload) <= MAX_FRAME:
        raise FrameError("IPC frame size")
    try:
        value = json.loads(
            payload.decode("utf-8"),
            object_pairs_hook=_object,
            parse_constant=_constant,
            parse_float=_float,
        )
    except (ValueError, UnicodeError, RecursionError):
        raise FrameError("Invalid IPC JSON") from None
    if not isinstance(value, dict):
        raise FrameError("IPC object required")
    return value


def send(channel: ByteChannel, value: dict[str, object], *, deadline: float) -> None:
    frame = encode(value)
    channel.write(frame[:4], deadline=deadline)
    channel.write(frame[4:], deadline=deadline)
