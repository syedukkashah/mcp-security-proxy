"""A bounded, read-only summary of event files for ``status`` (ADR-0016 decision 12).

The summary counts blocks per server over a recent window: every event whose verdict is
``block``, apart from approval-mode control events, whose verdict judges a mode request and not
a tool call (``core.EventType``). Hidden tools (``tools_checked``) and withheld results
(``result_checked``) count, as the Phase 5 plan (section 4.12) asks.

Bounds: at most ``max_files`` files, ``max_file_bytes`` per file and ``max_lines`` lines in all,
newest day first, so the most recent events are the ones kept when a cap is reached. A line
longer than ``max_line_bytes``, not valid JSON, or with a field of the wrong shape is skipped
and counted; nothing raises for what a file contains. Only server IDs, event kinds and reason
codes leave this module: no other event field, path below the directory, or text from a file.

Nothing is created or written. The directory is passed in; which directories to read (owner
decision D2 in ADR-0016) is decided by the caller from its environment.
"""

from __future__ import annotations

import json
import os
import re
import stat
from collections import Counter
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta
from pathlib import Path

from mcp_security_proxy.core import EventType, Verdict
from mcp_security_proxy.core.identifiers import SERVER_ID_PATTERN

__all__ = [
    "EventSummary",
    "ReaderLimits",
    "ServerBlocks",
    "summarise_events",
]

_DAY_DIR = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
# The pattern ``core.Reason.code`` enforces.
_REASON_CODE = re.compile(r"[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)+")
_MAX_REASON_CODE = 128
_KINDS = frozenset(kind.value for kind in EventType) - {EventType.APPROVAL_MODE_CONTROL.value}
_CHUNK = 64 * 1024


@dataclass(frozen=True)
class ReaderLimits:
    """The caps of one summary. The defaults keep a ``status`` run well under a second."""

    max_files: int = 2000
    max_file_bytes: int = 16 * 1024 * 1024
    max_lines: int = 500_000
    max_line_bytes: int = 64 * 1024
    top_reasons: int = 3


@dataclass(frozen=True)
class ServerBlocks:
    """Blocks recorded for one server ID, with counts by event kind and by reason code."""

    server_id: str
    blocks: int
    # ``(event kind, count)``, most common first.
    kinds: tuple[tuple[str, int], ...]
    # ``(reason code, count)``, most common first, at most ``ReaderLimits.top_reasons``.
    reasons: tuple[tuple[str, int], ...]


@dataclass(frozen=True)
class EventSummary:
    """What one events directory says about the window. Counts only; never event content."""

    directory: Path
    since: datetime
    exists: bool
    servers: tuple[ServerBlocks, ...] = ()
    files_read: int = 0
    # Files that could not be opened or were not regular files.
    files_unreadable: int = 0
    # Lines skipped: too long, not JSON, not an object, or a field of the wrong shape.
    lines_skipped: int = 0
    # A cap on files, bytes or lines was reached, so older events may be missing.
    truncated: bool = False


@dataclass
class _Tally:
    blocks: Counter[str] = field(default_factory=Counter)
    kinds: dict[str, Counter[str]] = field(default_factory=dict)
    reasons: dict[str, Counter[str]] = field(default_factory=dict)
    files_read: int = 0
    files_unreadable: int = 0
    lines: int = 0
    lines_skipped: int = 0
    truncated: bool = False


def _day_dirs(directory: Path, first: date, last: date) -> list[Path]:
    """The ``YYYY-MM-DD`` subdirectories from ``first`` to ``last``, newest first."""
    days: list[tuple[date, Path]] = []
    try:
        with os.scandir(directory) as entries:
            for entry in entries:
                if not _DAY_DIR.fullmatch(entry.name) or not entry.is_dir(follow_symlinks=False):
                    continue
                try:
                    day = date.fromisoformat(entry.name)
                except ValueError:
                    continue
                if first <= day <= last:
                    days.append((day, Path(entry.path)))
    except OSError:
        return []
    return [path for _day, path in sorted(days, reverse=True)]


def _event_files(day_dir: Path) -> list[Path]:
    """The ``*.jsonl`` regular files of one day, in a stable order. Links are not followed."""
    try:
        with os.scandir(day_dir) as entries:
            names = sorted(
                entry.name
                for entry in entries
                if entry.name.endswith(".jsonl") and entry.is_file(follow_symlinks=False)
            )
    except OSError:
        return []
    return [day_dir / name for name in names]


def _read_capped(path: Path, max_bytes: int) -> tuple[bytes, bool] | None:
    """Up to ``max_bytes`` of a regular file and whether it holds more; ``None`` if unreadable."""
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    # No final link, and no blocking on a FIFO someone put in place of an event file.
    flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        chunks: list[bytes] = []
        size = 0
        while size <= max_bytes:
            chunk = os.read(fd, min(_CHUNK, max_bytes + 1 - size))
            if not chunk:
                break
            chunks.append(chunk)
            size += len(chunk)
    except OSError:
        return None
    finally:
        os.close(fd)
    data = b"".join(chunks)
    return data[:max_bytes], len(data) > max_bytes


def _aware(text: object) -> datetime | None:
    if not isinstance(text, str) or len(text) > 64:
        return None
    try:
        value = datetime.fromisoformat(text)
    except ValueError:
        return None
    return value if value.utcoffset() is not None else None


def _reason_codes(value: object) -> list[str] | None:
    if not isinstance(value, list):
        return None
    codes: list[str] = []
    for code in value:
        if (
            not isinstance(code, str)
            or len(code) > _MAX_REASON_CODE
            or _REASON_CODE.fullmatch(code) is None
        ):
            return None
        codes.append(code)
    return codes


def _parse_line(line: bytes, since: datetime) -> tuple[str, str, list[str]] | bool:
    """``(server ID, kind, reason codes)`` for a counted block, ``True`` for a valid line that
    does not count, ``False`` for a malformed one."""
    try:
        event = json.loads(line.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        return False
    if not isinstance(event, dict):
        return False
    kind = event.get("event_type")
    verdict = event.get("verdict")
    server_id = event.get("server_id")
    timestamp = _aware(event.get("timestamp"))
    codes = _reason_codes(event.get("reason_codes", []))
    if (
        not isinstance(kind, str)
        or not isinstance(verdict, str)
        or not isinstance(server_id, str)
        or SERVER_ID_PATTERN.fullmatch(server_id) is None
        or timestamp is None
        or codes is None
    ):
        return False
    if kind == EventType.APPROVAL_MODE_CONTROL.value:
        return True
    if kind not in _KINDS:
        return False
    if verdict != Verdict.BLOCK.value or timestamp < since:
        return True
    return server_id, kind, codes


def _tally_file(tally: _Tally, path: Path, since: datetime, limits: ReaderLimits) -> None:
    read = _read_capped(path, limits.max_file_bytes)
    if read is None:
        tally.files_unreadable += 1
        return
    data, more = read
    tally.files_read += 1
    lines = data.split(b"\n")
    if more:
        # The last piece was cut at the byte cap: it is not judged, the file counts as truncated.
        tally.truncated = True
        lines.pop()
    elif lines and lines[-1] == b"":
        lines.pop()
    for line in lines:
        if tally.lines >= limits.max_lines:
            tally.truncated = True
            return
        tally.lines += 1
        if len(line) > limits.max_line_bytes:
            tally.lines_skipped += 1
            continue
        parsed = _parse_line(line.rstrip(b"\r"), since)
        if parsed is False:
            tally.lines_skipped += 1
        elif isinstance(parsed, tuple):
            server_id, kind, codes = parsed
            tally.blocks[server_id] += 1
            tally.kinds.setdefault(server_id, Counter())[kind] += 1
            tally.reasons.setdefault(server_id, Counter()).update(codes)


def _ranked(counter: Counter[str], limit: int | None = None) -> tuple[tuple[str, int], ...]:
    ranked = sorted(counter.items(), key=lambda item: (-item[1], item[0]))
    return tuple(ranked if limit is None else ranked[:limit])


def summarise_events(
    directory: Path,
    now: datetime,
    *,
    days: int = 7,
    limits: ReaderLimits | None = None,
) -> EventSummary:
    """Blocks per server in ``directory`` (``<state dir>/events``) over the last ``days`` days.

    ``now`` is an aware timestamp; event files sit in ``<YYYY-MM-DD>`` day directories named in
    UTC (``telemetry.paths``). A missing directory is an empty summary with ``exists`` false.
    """
    if now.utcoffset() is None:
        raise ValueError("now must be timezone-aware")
    limits = ReaderLimits() if limits is None else limits
    since = now - timedelta(days=days)
    try:
        exists = stat.S_ISDIR(os.stat(directory).st_mode)
    except OSError:
        exists = False
    if not exists:
        return EventSummary(directory=directory, since=since, exists=False)
    tally = _Tally()
    # A ``now`` in another time zone may name a day one off the UTC day directories.
    first, last = since.date() - timedelta(days=1), now.date() + timedelta(days=1)
    files = (path for day in _day_dirs(directory, first, last) for path in _event_files(day))
    for opened, path in enumerate(files):
        if opened >= limits.max_files or tally.lines >= limits.max_lines:
            tally.truncated = True
            break
        _tally_file(tally, path, since, limits)
    servers = tuple(
        ServerBlocks(
            server_id=server_id,
            blocks=count,
            kinds=_ranked(tally.kinds[server_id]),
            reasons=_ranked(tally.reasons[server_id], limits.top_reasons),
        )
        for server_id, count in _ranked(tally.blocks)
    )
    return EventSummary(
        directory=directory,
        since=since,
        exists=True,
        servers=servers,
        files_read=tally.files_read,
        files_unreadable=tally.files_unreadable,
        lines_skipped=tally.lines_skipped,
        truncated=tally.truncated,
    )
