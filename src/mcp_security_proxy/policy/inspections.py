"""Persistent, atomic store of completed tool-descriptor inspections (ADR-0009 point 16).

Kept apart from the identity pins (``pinning.py``) on purpose: a pin proves continuity, a
record says what the guard found for one exact descriptor under one detector configuration.
Records are keyed by server, tool name, descriptor fingerprint and the guard's ``config_id``, so
a changed descriptor or a changed detector never reuses an old finding. Re-pinning never
touches this file.

Like the pin store: every operation re-reads the file, writes are atomic (temporary file, fsync,
replace), there is no process lock (concurrent writers can lose an update, never corrupt the
file), and a corrupt or unreadable store is never silently reset: it raises
``InspectionStoreError`` and the caller fails closed.
"""

from __future__ import annotations

import json
import os
import tempfile
from contextlib import suppress
from pathlib import Path
from typing import Literal

import platformdirs
from pydantic import BaseModel, ConfigDict, field_validator, model_validator

from mcp_security_proxy.core import ToolInspectionRecord

__all__ = ["InspectionStoreError", "JsonInspectionStore", "default_inspections_path"]

_Key = tuple[str, str, str, str]


class InspectionStoreError(ValueError):
    """The inspection store cannot be safely read or written; callers must fail closed."""


class _Document(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    version: Literal[1]
    records: tuple[ToolInspectionRecord, ...]

    @field_validator("version", mode="before")
    @classmethod
    def _integer_version(cls, value: object) -> object:
        if type(value) is not int:
            raise ValueError("version must be an integer")
        return value

    @model_validator(mode="after")
    def _unique_keys(self) -> _Document:
        keys = [_key_of(record) for record in self.records]
        if len(keys) != len(set(keys)):
            raise ValueError("duplicate inspection record")
        return self


def _key_of(record: ToolInspectionRecord) -> _Key:
    return (record.server_id, record.tool_name, record.fingerprint, record.config_id)


def _unique_object_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    """Duplicate JSON keys could silently discard data; reject them as malformed."""
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate inspection-store key")
        result[key] = value
    return result


def default_inspections_path() -> Path:
    """Next to the pin store, in a separate file."""
    return platformdirs.user_state_path("mcp-security-proxy", appauthor=False) / "inspections.json"


class JsonInspectionStore:
    """Implements ``core.InspectionStore``; construction only selects a path.

    ``validate`` reads the file once so a guard mode can refuse to start on a corrupt store
    instead of discovering it at the first listing. A missing file is an empty store; the first
    ``put`` creates it and its parent directories.
    """

    def __init__(self, path: Path | None = None) -> None:
        self.path = path if path is not None else default_inspections_path()

    def validate(self) -> None:
        """Raise ``InspectionStoreError`` if the store exists but is unreadable or invalid."""
        self._read()

    def get(
        self, server_id: str, tool_name: str, fingerprint: str, config_id: str
    ) -> ToolInspectionRecord | None:
        wanted = (server_id, tool_name, fingerprint, config_id)
        for record in self._read().records:
            if _key_of(record) == wanted:
                return record
        return None

    def put(self, record: ToolInspectionRecord) -> None:
        if not isinstance(record, ToolInspectionRecord):
            raise TypeError("expected a ToolInspectionRecord")
        key = _key_of(record)
        kept = tuple(old for old in self._read().records if _key_of(old) != key)
        self._write(_Document(version=1, records=(*kept, record)))

    def _read(self) -> _Document:
        try:
            text = self.path.read_text(encoding="utf-8")
        except FileNotFoundError:
            return _Document(version=1, records=())
        except (OSError, UnicodeError):
            raise InspectionStoreError(f"Cannot read inspection store: {self.path}") from None
        try:
            return _Document.model_validate(json.loads(text, object_pairs_hook=_unique_object_keys))
        except (ValueError, RecursionError):
            raise InspectionStoreError(f"Invalid inspection store: {self.path}") from None

    def _write(self, document: _Document) -> None:
        temporary: Path | None = None
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=self.path.parent,
                prefix=f".{self.path.name}.",
                suffix=".tmp",
                delete=False,
            ) as stream:
                temporary = Path(stream.name)
                json.dump(document.model_dump(mode="json"), stream, indent=2, sort_keys=True)
                stream.write("\n")
                stream.flush()
                os.fsync(stream.fileno())
            # The handle is closed before replace, as required on Windows.
            os.replace(temporary, self.path)
        except (OSError, ValueError):
            raise InspectionStoreError(f"Cannot write inspection store: {self.path}") from None
        finally:
            if temporary is not None:
                with suppress(OSError):
                    temporary.unlink(missing_ok=True)
