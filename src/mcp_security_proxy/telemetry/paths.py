"""Default on-disk location of telemetry event files."""

from __future__ import annotations

import hashlib
import re
from datetime import datetime
from pathlib import Path

import platformdirs

__all__ = ["default_events_path"]

APP_NAME = "mcp-security-proxy"
_MAX_SESSION_CHARS = 64
_UNSAFE = re.compile(r"[^A-Za-z0-9_-]")
# Device names Windows reserves in any directory, with or without an extension. A session file
# called e.g. ``NUL.jsonl`` could be swallowed by the null device, so these take the hash path.
_RESERVED = frozenset(
    {"CON", "PRN", "AUX", "NUL"} | {f"{prefix}{n}" for prefix in ("COM", "LPT") for n in range(10)}
)


def _safe_session(session_id: str) -> str:
    """Reduce a session ID to a safe file stem: ``[A-Za-z0-9_-]{1,64}``.

    Every other character is dropped, so separators, ``..``, drive letters and control
    characters cannot survive and the stem can never traverse out of its directory. If nothing
    is left, or the result is a Windows device name, the stem is the SHA-256 hex digest of the
    original ID instead (64 characters, deterministic per session).
    """
    safe = _UNSAFE.sub("", session_id)[:_MAX_SESSION_CHARS]
    if not safe or safe.upper() in _RESERVED:
        # "surrogatepass" so a lone surrogate (possible from JSON input) cannot raise here.
        return hashlib.sha256(session_id.encode("utf-8", "surrogatepass")).hexdigest()
    return safe


def default_events_path(session_id: str, now: datetime) -> Path:
    """Return the default JSONL events file for a session.

    The layout is ``<user state dir>/events/<YYYY-MM-DD>/<safe session>.jsonl``, where the date
    is formatted from ``now`` as given (callers pass an aware UTC timestamp). Nothing is
    created on disk; ``JsonlEventSink`` creates the directories on its first write.
    """
    base = platformdirs.user_state_path(APP_NAME, appauthor=False)
    return base / "events" / f"{now:%Y-%m-%d}" / f"{_safe_session(session_id)}.jsonl"
