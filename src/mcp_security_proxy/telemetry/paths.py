"""Default on-disk location of telemetry event files."""

from __future__ import annotations

import hashlib
import re
from datetime import datetime
from pathlib import Path

import platformdirs

__all__ = ["default_events_path"]

APP_NAME = "mcp-security-proxy"
_MAX_PREFIX_CHARS = 64
_DIGEST_CHARS = 12
_FALLBACK_PREFIX = "session"
_UNSAFE = re.compile(r"[^A-Za-z0-9_-]")
# Device names Windows reserves in any directory, with or without an extension. The digest suffix
# already keeps a stem from being exactly one of these; the prefix is replaced too, as a second
# line of defence, because a file swallowed by e.g. the null device would lose the audit trail.
_RESERVED = frozenset(
    {"CON", "PRN", "AUX", "NUL"} | {f"{prefix}{n}" for prefix in ("COM", "LPT") for n in range(10)}
)


def _safe_session(session_id: str) -> str:
    """Map a session ID to a safe, readable and per-session file stem.

    The stem is ``<prefix>-<digest>``:

    * ``prefix`` is the ID with every character outside ``[A-Za-z0-9_-]`` dropped, truncated to
      64 characters, so separators, ``..``, drive letters and control characters cannot survive
      and the stem can never traverse out of its directory. If nothing is left, or the prefix is
      a Windows device name, it is ``session`` instead.
    * ``digest`` is the first 12 hex characters of the SHA-256 of the full, original ID, so IDs
      that sanitise or truncate to the same prefix (``a/b`` and ``ab``) still get separate files.
    """
    # "surrogatepass" so a lone surrogate (possible from JSON input) cannot raise here.
    digest = hashlib.sha256(session_id.encode("utf-8", "surrogatepass")).hexdigest()
    prefix = _UNSAFE.sub("", session_id)[:_MAX_PREFIX_CHARS]
    if not prefix or prefix.upper() in _RESERVED:
        prefix = _FALLBACK_PREFIX
    return f"{prefix}-{digest[:_DIGEST_CHARS]}"


def default_events_path(session_id: str, now: datetime) -> Path:
    """Return the default JSONL events file for a session.

    The layout is ``<user state dir>/events/<YYYY-MM-DD>/<safe session>.jsonl``, where the date
    is formatted from ``now`` as given (callers pass an aware UTC timestamp). Nothing is
    created on disk; ``JsonlEventSink`` creates the directories on its first write.
    """
    base = platformdirs.user_state_path(APP_NAME, appauthor=False)
    return base / "events" / f"{now:%Y-%m-%d}" / f"{_safe_session(session_id)}.jsonl"
