"""Untrusted-flow state and the shared session taint marker (ADR-0024 sections 1 and 5).

``LocalFlowState`` satisfies ``core.FlowState``. It keeps, in memory, whether this proxy delivered
an untrusted result and the newest eight sources (server, tool, time; never content). When the
session is linked (the ADR-0013 section 4 client and session ID), ``mark`` also creates the
session's **taint marker**: one empty file in the intent state directory, named like the intent
record (``record_name``) but with the suffix ``.taint``. The Claude Code ``PostToolUse`` hook
creates the same file (``intent.hook``), so every proxy of the session and the hook share one
signal.

The marker holds no content and no names. It is created exclusively (``O_CREAT | O_EXCL``) with
the intent store's private-file rules (``0600`` in a ``0700`` directory on POSIX; the per-user
profile ACL on Windows), so the state only moves from clean to tainted and needs no lock. A proxy
never rewrites it or removes a live one. A marker untouched for the intent store's retention
(``MAX_TTL_S``) is expired: it reads as missing, and the next mark or hook run replaces it.
Because ``IntentStore.purge`` only removes ``.json`` records, ``purge_markers`` removes expired
markers; the hook calls it after its own writes.

``assess`` reports ``LOCAL`` when this proxy marked, otherwise ``SESSION`` when the marker
exists, ``CLEAN`` when it is not found (a missing marker or directory is not an error) and
``UNKNOWN`` on any other failure (fail closed). It never raises.
"""

from __future__ import annotations

import contextlib
import os
import stat
import time
from collections import deque
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

from mcp_security_proxy.core import (
    DecisionContext,
    FlowAssessment,
    FlowSource,
    FlowTaint,
)
from mcp_security_proxy.intent.hook import CLAUDE_CODE, MAX_SESSION_ID_CHARS
from mcp_security_proxy.intent.store import (
    MAX_TTL_S,
    IntentStore,
    _private,
    default_intent_dir,
    record_name,
)

__all__ = [
    "MARKER_SUFFIX",
    "MAX_SOURCES",
    "LocalFlowState",
    "create_marker",
    "marker_name",
    "marker_state",
    "purge_markers",
]

MARKER_SUFFIX = ".taint"
MAX_SOURCES = 8
_PURGE_SCAN_LIMIT = 1024


def marker_name(client: str, session_id: str) -> str:
    """The marker's file name: the intent record's digest with ``.taint``; never raw IDs."""
    return record_name(client, session_id).removesuffix(".json") + MARKER_SUFFIX


def _valid_session_id(session_id: str | None) -> bool:
    return (
        isinstance(session_id, str)
        and bool(session_id)
        and len(session_id) <= MAX_SESSION_ID_CHARS
        and session_id.isprintable()
    )


def _expired(st: os.stat_result, now: float) -> bool:
    return now - st.st_mtime > MAX_TTL_S


def create_marker(
    directory: Path,
    client: str,
    session_id: str,
    *,
    clock: Callable[[], float] = time.time,
) -> None:
    """Create the session's marker exclusively; an existing live marker is left untouched.

    Raises ``OSError`` if the directory or file cannot be used. Callers that must not fail
    suppress it.
    """
    IntentStore(directory)._ensure_directory()  # same package: one directory rule set
    path = directory / marker_name(client, session_id)
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0)
    for attempt in (0, 1):
        try:
            os.close(os.open(path, flags, 0o600))
            return
        except FileExistsError:
            if attempt:
                return  # replaced concurrently: some marker stands
            st = os.lstat(path)
            if not stat.S_ISREG(st.st_mode) or not _expired(st, clock()):
                return
            with contextlib.suppress(FileNotFoundError):
                os.unlink(path)  # expired with the intent retention; recreate fresh


def marker_state(
    directory: Path,
    client: str,
    session_id: str,
    *,
    clock: Callable[[], float] = time.time,
) -> FlowTaint:
    """``SESSION`` if a live marker exists, ``CLEAN`` if not found, else ``UNKNOWN``. No raise."""
    try:
        try:
            dir_st = os.lstat(directory)
        except FileNotFoundError:
            return FlowTaint.CLEAN
        if not stat.S_ISDIR(dir_st.st_mode) or not _private(dir_st):
            return FlowTaint.UNKNOWN
        try:
            st = os.lstat(directory / marker_name(client, session_id))
        except FileNotFoundError:
            return FlowTaint.CLEAN
        if not stat.S_ISREG(st.st_mode) or not _private(st):
            return FlowTaint.UNKNOWN
        return FlowTaint.CLEAN if _expired(st, clock()) else FlowTaint.SESSION
    except Exception:  # fail closed on any other error
        return FlowTaint.UNKNOWN


def purge_markers(directory: Path, *, clock: Callable[[], float] = time.time) -> None:
    """Remove markers older than the intent retention (bounded scan). Never raises."""
    cutoff = clock() - MAX_TTL_S
    with contextlib.suppress(Exception), os.scandir(directory) as scan:
        for count, entry in enumerate(scan):
            if count >= _PURGE_SCAN_LIMIT:
                break
            if not entry.name.endswith(MARKER_SUFFIX):
                continue
            with contextlib.suppress(OSError):
                st = entry.stat(follow_symlinks=False)
                if stat.S_ISREG(st.st_mode) and _private(st) and st.st_mtime < cutoff:
                    os.unlink(entry.path)


class LocalFlowState:
    """In-memory taint for this proxy plus the shared session marker. Synchronous and bounded."""

    def __init__(
        self,
        session_id: str | None,
        *,
        client: str = CLAUDE_CODE,
        directory: Path | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._session_id = session_id if _valid_session_id(session_id) else None
        self._client = client
        self._directory = default_intent_dir() if directory is None else directory
        self._clock = clock
        self._local = False
        self._sources: deque[FlowSource] = deque(maxlen=MAX_SOURCES)  # newest on the left

    def mark(self, server_id: str, tool_name: str, ctx: DecisionContext) -> None:
        """Record an untrusted source delivered by this proxy. Never raises."""
        self._local = True  # first: nothing below may lose the taint
        with contextlib.suppress(Exception):
            self._sources.appendleft(
                FlowSource(
                    server_id=server_id,
                    tool_name=tool_name,
                    seen_at=datetime.fromtimestamp(self._clock(), UTC),
                )
            )
        if self._session_id is not None:
            with contextlib.suppress(Exception):
                create_marker(self._directory, self._client, self._session_id, clock=self._clock)

    def assess(self, ctx: DecisionContext) -> FlowAssessment:
        """``LOCAL``, else the shared marker's state. Never raises."""
        try:
            if self._local:
                return FlowAssessment(state=FlowTaint.LOCAL, sources=tuple(self._sources))
            if self._session_id is None:
                return FlowAssessment(state=FlowTaint.CLEAN)
            state = marker_state(self._directory, self._client, self._session_id, clock=self._clock)
            return FlowAssessment(state=state)
        except Exception:  # fail closed
            return FlowAssessment(state=FlowTaint.LOCAL if self._local else FlowTaint.UNKNOWN)
