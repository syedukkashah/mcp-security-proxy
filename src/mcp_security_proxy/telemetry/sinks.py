"""Telemetry sinks: destinations for ``SecurityEvent`` records (capability H1, ADR-0004).

Every sink satisfies ``core.EventSink`` structurally. Sinks receive only ``SecurityEvent``
objects, whose schema has no field that can hold raw content, arguments, descriptions or intent,
so nothing written here can retain sensitive text; content appears only as a ``ContentDigest``.
"""

from __future__ import annotations

import threading
from pathlib import Path
from types import TracebackType
from typing import TextIO

from mcp_security_proxy.core import SecurityEvent

__all__ = ["JsonlEventSink", "MemoryEventSink", "NullEventSink"]


class JsonlEventSink:
    """Append each event as one JSON line to a UTF-8 file.

    The parent directories and the file are created lazily on the first ``emit``, so a session
    that never records anything leaves no trace on disk. Lines always end in ``\\n`` (also on
    Windows) and the file is flushed after every event, so a crash loses at most the event being
    written. A lock serialises writes, so events emitted from several threads never interleave
    within a line. ``emit`` raises after ``close``; it never retries a failed write.
    """

    def __init__(self, path: Path) -> None:
        self._path = path
        self._lock = threading.Lock()
        self._file: TextIO | None = None
        self._closed = False

    @property
    def path(self) -> Path:
        """The file this sink appends to."""
        return self._path

    def emit(self, event: SecurityEvent) -> None:
        """Append one event as a single JSON line and flush it to the operating system."""
        # Pydantic's compact JSON escapes control characters, so the line has no raw newline.
        line = event.model_dump_json() + "\n"
        with self._lock:
            if self._closed:
                raise ValueError("event sink is closed")
            if self._file is None:
                self._path.parent.mkdir(parents=True, exist_ok=True)
                self._file = self._path.open("a", encoding="utf-8", newline="\n")
            self._file.write(line)
            self._file.flush()

    def close(self) -> None:
        """Close the file if it was opened. Safe to call more than once."""
        with self._lock:
            self._closed = True
            if self._file is not None:
                file, self._file = self._file, None
                file.close()

    def __enter__(self) -> JsonlEventSink:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.close()


class MemoryEventSink:
    """Keep events in memory, in emission order, for tests and evaluation."""

    def __init__(self) -> None:
        self.events: list[SecurityEvent] = []

    def emit(self, event: SecurityEvent) -> None:
        """Record one event."""
        self.events.append(event)


class NullEventSink:
    """Discard every event (telemetry disabled)."""

    def emit(self, event: SecurityEvent) -> None:
        """Do nothing."""
