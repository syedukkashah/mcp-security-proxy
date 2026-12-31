"""Persistent, atomic, trust-on-first-use tool pins.

Every check and repin re-reads the file before any write. There is no process
lock: concurrent writers can both read the same snapshot, and the last replace
wins, possibly losing another writer's update. Atomicity prevents partial JSON,
not lost updates. A corrupt existing store is never silently reset.
"""

from __future__ import annotations

import json
import os
import tempfile
from contextlib import suppress
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Annotated, Literal

import platformdirs
from pydantic import BaseModel, BeforeValidator, ConfigDict, Field, field_validator

from mcp_security_proxy.core import PinnedTool, ToolDescriptor, TrustStatus

_Key = Annotated[str, Field(min_length=1)]


class PinStoreError(ValueError):
    """The pin store cannot be safely read or written; callers must fail closed."""


def _integer_version(value: object) -> object:
    if type(value) is not int:
        raise ValueError("version must be an integer")
    return value


# ``Literal[1]`` alone also accepts ``true`` and ``1.0``.
_VersionOne = Annotated[Literal[1], BeforeValidator(_integer_version)]


class _Model(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class _Pin(_Model):
    fingerprint: Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
    first_seen: str

    @field_validator("first_seen")
    @classmethod
    def _utc_timestamp(cls, value: str) -> str:
        timestamp = datetime.fromisoformat(value)
        if timestamp.tzinfo is None or timestamp.utcoffset() != timedelta(0):
            raise ValueError("first_seen must be an ISO-8601 UTC timestamp")
        return value


class _Document(_Model):
    version: _VersionOne
    pins: dict[_Key, dict[_Key, _Pin]]


def _unique_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    """Duplicate JSON keys could silently discard pins; reject them as malformed."""
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate pin-store key")
        result[key] = value
    return result


class JsonPinStore:
    """Implements core.IdentityStore without touching disk until check/repin.

    Construction only selects a path. The first new pin creates parent directories.
    Concurrent processes use fresh snapshots before writes, with last-write-wins
    races as described in the module docstring; this is not a transactional store.
    """

    def __init__(self, path: Path | None = None) -> None:
        self.path = (
            path
            if path is not None
            else platformdirs.user_state_path("mcp-security-proxy", appauthor=False) / "pins.json"
        )

    def _read(self) -> _Document:
        try:
            text = self.path.read_text(encoding="utf-8")
        except FileNotFoundError:
            return _Document(version=1, pins={})
        except (OSError, UnicodeError):
            raise PinStoreError(f"Cannot read pin store: {self.path}") from None
        try:
            return _Document.model_validate(json.loads(text, object_pairs_hook=_unique_keys))
        except (ValueError, RecursionError):
            raise PinStoreError(f"Invalid pin store: {self.path}") from None

    def check(self, descriptor: ToolDescriptor) -> TrustStatus:
        document = self._read()
        pin = document.pins.get(descriptor.server_id, {}).get(descriptor.name)
        fingerprint = descriptor.fingerprint()
        if pin is not None:
            return TrustStatus.PINNED if pin.fingerprint == fingerprint else TrustStatus.CHANGED
        document.pins.setdefault(descriptor.server_id, {})[descriptor.name] = _Pin(
            fingerprint=fingerprint, first_seen=datetime.now(UTC).isoformat()
        )
        self._write(document)
        return TrustStatus.NEW

    def repin(self, descriptor: ToolDescriptor) -> None:
        document = self._read()
        tools = document.pins.setdefault(descriptor.server_id, {})
        existing = tools.get(descriptor.name)
        # first_seen records the first sighting of the name; accepting a new fingerprint must
        # not make an established tool look newer than a later copycat (ADR-0021).
        first_seen = existing.first_seen if existing is not None else datetime.now(UTC).isoformat()
        tools[descriptor.name] = _Pin(fingerprint=descriptor.fingerprint(), first_seen=first_seen)
        self._write(document)

    def pinned_tools(self) -> tuple[PinnedTool, ...]:
        document = self._read()
        return tuple(
            PinnedTool(
                server_id=server_id,
                tool_name=tool_name,
                first_seen=datetime.fromisoformat(pin.first_seen),
            )
            for server_id, tools in sorted(document.pins.items())
            for tool_name, pin in sorted(tools.items())
        )

    def _write(self, document: _Document) -> None:
        try:
            write_json_atomically(self.path, document.model_dump(mode="json"))
        except (OSError, ValueError):
            raise PinStoreError(f"Cannot write pin store: {self.path}") from None


def write_json_atomically(path: Path, payload: object) -> None:
    """Replace ``path`` with ``payload`` as JSON through a synced temporary file.

    Raises ``OSError`` or ``ValueError``; callers translate them into their own store error.
    """
    temporary: Path | None = None
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=path.parent,
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as stream:
            temporary = Path(stream.name)
            json.dump(payload, stream, indent=2, sort_keys=True)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        # The handle is closed before replace, as required on Windows.
        os.replace(temporary, path)
    finally:
        if temporary is not None:
            # Preserve the original write error; cleanup is best effort if
            # the filesystem itself refuses deletion.
            with suppress(OSError):
                temporary.unlink(missing_ok=True)
