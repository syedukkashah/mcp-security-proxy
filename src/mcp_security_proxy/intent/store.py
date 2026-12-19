"""Local intent records: per-prompt snapshots of destination and scope digests (ADR-0013 §1, D18).

One JSON file per (client, session) under ``<user state dir>/intent/``, named from a versioned
digest of both. It holds an ordered list of snapshots, one per prompt: the capture time and the
digests of what that prompt named (possibly none): destinations (ADR-0013) and, from record
version 3, the kind-tagged forms of the sensitive values it names (ADR-0023 section 2). Prompt
text, raw values and session IDs are never written.

Writer bounds (implementation limits, not settings): a serialized record of at most 1 MiB, at
most 128 snapshots and 4,096 digest entries, and at most seven days of history (the largest TTL
the policy allows). The oldest complete snapshots are evicted first; a new snapshot is never
truncated. If a new snapshot cannot be stored whole, the session's record is removed instead, so
no older snapshot stands in for the latest prompt. Updates are serialized by a bounded lock file
and published by atomic replacement.

Readers filter each snapshot with their own ``ttl_s``. ``scope = "latest_prompt"`` uses only the
newest snapshot, even if it is empty; ``scope = "session"`` uses the union of the unexpired
snapshots. A snapshot keeps its own capture time: a later prompt never refreshes it. A corrupt,
future-dated, unknown-version, unreadable or foreign record is no record. A record whose newest
snapshot has expired is removed. A version 2 record still serves ``load`` (destinations) but gives
no scope information to ``load_scope``; the next prompt replaces it with a version 3 record,
without its older snapshots, which hold no scope digests.

On POSIX the directory is ``0700`` and each file ``0600``; a record that is not a regular file,
that the current user does not own, or that grants the group or others any access is ignored, and
so is a directory with such access or another owner. On Windows the per-user profile directory's
default access control is relied on; that protects these non-authorizing records less than the
approval token, and is not a confidentiality guarantee.
"""

from __future__ import annotations

import contextlib
import errno
import hashlib
import json
import math
import os
import re
import stat
import sys
import tempfile
import time
from collections.abc import Callable, Iterable, Iterator
from pathlib import Path
from typing import Literal

import platformdirs

__all__ = [
    "MAX_DIGESTS",
    "MAX_RECORD_BYTES",
    "MAX_SNAPSHOTS",
    "MAX_TTL_S",
    "IntentStore",
    "Scope",
    "default_intent_dir",
    "record_name",
]

APP_NAME = "mcp-security-proxy"  # the same application directory as telemetry/paths.py
RECORD_VERSION = 3  # 3 added request-derived scope digests (ADR-0023)
_LEGACY_VERSION = 2  # still read for destinations; it holds no scope information
_NAME_VERSION = 2  # in the file name: unchanged, so an upgrade replaces the old record in place
MAX_RECORD_BYTES = 1 << 20
MAX_SNAPSHOTS = 128
MAX_DIGESTS = 4096
MAX_TTL_S = 604800.0  # IntentSettings.ttl_s upper bound: the writer keeps seven days at most
CLOCK_SKEW_S = 60.0  # timestamps further in the future than this are not trusted
LOCK_TIMEOUT_S = 2.0
LOCK_STALE_S = 30.0
_LOCK_POLL_S = 0.01
_PURGE_SCAN_LIMIT = 1024
_DIGEST = re.compile(r"[0-9a-f]{64}")
_STORE_FILE = re.compile(r"[0-9a-f]{64}\.json(?:\.lock)?")
_TEMP_PREFIX = ".tmp-"

Scope = Literal["latest_prompt", "session"]
_Snapshot = tuple[float, frozenset[str]]
_Record = tuple[int, list[_Snapshot]]  # (version, snapshots)


def default_intent_dir() -> Path:
    """``<user state dir>/intent``; nothing is created."""
    return platformdirs.user_state_path(APP_NAME, appauthor=False) / "intent"


def record_name(client: str, session_id: str) -> str:
    """The file name of the record for (client, session): a digest, never the raw IDs."""
    key = f"intent-record/{_NAME_VERSION}\0{client}\0{session_id}"
    return hashlib.sha256(key.encode("utf-8", "surrogatepass")).hexdigest() + ".json"


def _private(st: os.stat_result) -> bool:
    """POSIX: owned by the current user with no group or other access. Windows: always."""
    if sys.platform == "win32":
        return True
    return st.st_uid == os.geteuid() and not st.st_mode & 0o077


def _timestamp(value: object) -> float | None:
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    try:
        number = float(value)
    except OverflowError:
        return None
    return number if math.isfinite(number) and number >= 0.0 else None


def _parse(data: bytes) -> _Record | None:
    """Version and snapshots oldest first, or ``None`` if malformed or out of bounds."""
    try:
        obj = json.loads(data.decode("utf-8"))
    except (ValueError, RecursionError):
        return None
    version = obj.get("version") if isinstance(obj, dict) else None
    if version not in (RECORD_VERSION, _LEGACY_VERSION) or not isinstance(obj, dict):
        return None
    raw = obj.get("snapshots")
    if not isinstance(raw, list) or not raw or len(raw) > MAX_SNAPSHOTS:
        return None
    snapshots: list[_Snapshot] = []
    total = 0
    previous = 0.0
    for item in raw:
        if not isinstance(item, dict) or set(item) != {"t", "d"}:
            return None
        when = _timestamp(item["t"])
        digests = item["d"]
        if when is None or when < previous or not isinstance(digests, list):
            return None
        total += len(digests)
        if total > MAX_DIGESTS or not all(
            isinstance(digest, str) and _DIGEST.fullmatch(digest) for digest in digests
        ):
            return None
        snapshots.append((when, frozenset(digests)))
        previous = when
    return version, snapshots


def _serialize(snapshots: list[_Snapshot]) -> bytes:
    payload = {
        "version": RECORD_VERSION,
        "snapshots": [{"t": when, "d": sorted(digests)} for when, digests in snapshots],
    }
    return json.dumps(payload, separators=(",", ":")).encode("ascii")


class IntentStore:
    """Reads and writes intent records in one directory (default: ``default_intent_dir()``)."""

    def __init__(
        self, directory: Path | None = None, *, clock: Callable[[], float] = time.time
    ) -> None:
        self._directory = default_intent_dir() if directory is None else directory
        self._clock = clock

    @property
    def directory(self) -> Path:
        return self._directory

    def path_for(self, client: str, session_id: str) -> Path:
        return self._directory / record_name(client, session_id)

    # ------------------------------------------------------------------ reading

    def _directory_ok(self) -> bool:
        if sys.platform == "win32":
            return self._directory.is_dir()
        try:
            st = os.lstat(self._directory)
        except OSError:
            return False
        return stat.S_ISDIR(st.st_mode) and _private(st)

    def _read(self, path: Path) -> _Record | None:
        """The parsed record, or ``None`` if missing, unreadable, foreign or malformed."""
        if not self._directory_ok():
            return None
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
        flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        try:
            fd = os.open(path, flags)
        except OSError:
            return None
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or not _private(st):
                return None
            if st.st_size > MAX_RECORD_BYTES:
                return None
            chunks: list[bytes] = []
            size = 0
            while size <= MAX_RECORD_BYTES:
                chunk = os.read(fd, MAX_RECORD_BYTES + 1 - size)
                if not chunk:
                    break
                chunks.append(chunk)
                size += len(chunk)
        except OSError:
            return None
        finally:
            os.close(fd)
        if size > MAX_RECORD_BYTES:
            return None
        return _parse(b"".join(chunks))

    def load(
        self, client: str, session_id: str, ttl_s: float, scope: Scope = "latest_prompt"
    ) -> frozenset[str] | None:
        """The digests that count under ``scope`` and ``ttl_s``, or ``None`` without a record.

        A record whose newest snapshot is older than ``ttl_s`` is removed. Never raises
        ``OSError``.
        """
        loaded = self._load(client, session_id, ttl_s, scope)
        return None if loaded is None else loaded[1]

    def load_scope(
        self, client: str, session_id: str, ttl_s: float, scope: Scope = "latest_prompt"
    ) -> frozenset[str] | None:
        """Like ``load``, but ``None`` for a record that holds no request-derived scope.

        A record of an older version names destinations only: it is a record for ``load`` and
        gives no scope information here (ADR-0023 section 2).
        """
        loaded = self._load(client, session_id, ttl_s, scope)
        if loaded is None or loaded[0] != RECORD_VERSION:
            return None
        return loaded[1]

    def _load(
        self, client: str, session_id: str, ttl_s: float, scope: Scope
    ) -> tuple[int, frozenset[str]] | None:
        path = self.path_for(client, session_id)
        record = self._read(path)
        if record is None:
            return None
        version, snapshots = record
        now = self._clock()
        newest = snapshots[-1][0]
        if newest > now + CLOCK_SKEW_S:
            return None  # future-dated
        if now - newest > ttl_s:
            # Recheck while holding the writer lock: a concurrent writer may already
            # have replaced the expired record with a fresh prompt snapshot.
            with contextlib.suppress(OSError), self._locked(path):
                current = self._read(path)
                current_now = self._clock()
                if current and current_now - current[1][-1][0] > ttl_s:
                    self._remove(path)
            return None
        if scope == "latest_prompt":
            return version, snapshots[-1][1]
        union = frozenset().union(*(digests for when, digests in snapshots if now - when <= ttl_s))
        return version, union

    # ------------------------------------------------------------------ writing

    def _ensure_directory(self) -> None:
        self._directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        if sys.platform == "win32":
            return
        st = os.lstat(self._directory)
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid():
            raise PermissionError("intent directory is not a directory owned by this user")
        if st.st_mode & 0o077:
            os.chmod(self._directory, 0o700)

    @contextlib.contextmanager
    def _locked(self, path: Path) -> Iterator[None]:
        """Serialize updates of one record with an exclusive lock file (bounded wait)."""
        lock = path.with_name(path.name + ".lock")
        deadline = time.monotonic() + LOCK_TIMEOUT_S
        while True:
            try:
                fd = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            except FileExistsError:
                with contextlib.suppress(OSError):
                    if time.time() - os.lstat(lock).st_mtime > LOCK_STALE_S:
                        os.unlink(lock)  # left behind by a crashed writer
                        continue
                if time.monotonic() >= deadline:
                    raise TimeoutError("intent record is locked") from None
            except PermissionError as exc:
                # Windows can report EACCES while the previous lock is pending deletion.
                # CRT os.open exposes errno, not a distinguishing winerror. Retry only
                # acquisition; a real denial still raises at the same bounded deadline.
                if sys.platform != "win32" or exc.errno != errno.EACCES:
                    raise
                if time.monotonic() >= deadline:
                    raise
            else:
                os.close(fd)
                break
            time.sleep(_LOCK_POLL_S)
        try:
            yield
        finally:
            with contextlib.suppress(OSError):
                os.unlink(lock)

    def _write(self, path: Path, payload: bytes) -> None:
        # mkstemp creates the file 0600 on POSIX, exclusively, in the target directory.
        fd, temporary = tempfile.mkstemp(dir=self._directory, prefix=_TEMP_PREFIX, suffix=".json")
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary, path)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(temporary)
            raise

    def add_snapshot(self, client: str, session_id: str, digests: Iterable[str]) -> None:
        """Store one prompt's digests (possibly none) as the newest snapshot.

        Evicts the oldest whole snapshots to stay within bounds. A snapshot that cannot be
        stored whole removes the record instead. May raise ``OSError`` or ``TimeoutError``.
        """
        new = frozenset(digests)
        if not all(_DIGEST.fullmatch(digest) for digest in new):
            raise ValueError("not a destination digest")
        self._ensure_directory()
        path = self.path_for(client, session_id)
        with self._locked(path):
            now = self._clock()
            if len(new) > MAX_DIGESTS:
                self._remove(path)
                return
            previous = self._read(path)
            # An older-version record holds no scope digests: a v3 record must not carry its
            # snapshots, or a value named in them would read as unnamed.
            kept = [
                (when, old)
                for when, old in (previous[1] if previous and previous[0] == RECORD_VERSION else [])
                if when <= now and now - when <= MAX_TTL_S
            ]
            snapshots = [*kept, (now, new)]
            while len(snapshots) > MAX_SNAPSHOTS or (
                sum(len(item[1]) for item in snapshots) > MAX_DIGESTS
            ):
                snapshots.pop(0)
            payload = _serialize(snapshots)
            while len(payload) > MAX_RECORD_BYTES and len(snapshots) > 1:
                snapshots.pop(0)
                payload = _serialize(snapshots)
            if len(payload) > MAX_RECORD_BYTES:
                self._remove(path)
                return
            self._write(path, payload)

    def _remove(self, path: Path) -> None:
        with contextlib.suppress(FileNotFoundError):
            st = os.lstat(path)
            if stat.S_ISREG(st.st_mode) and _private(st):
                path.unlink()

    def invalidate(self, client: str, session_id: str) -> None:
        """Remove the session's record: a prompt could not be captured whole. May raise."""
        if not self._directory_ok():
            return
        path = self.path_for(client, session_id)
        with self._locked(path):
            self._remove(path)

    def purge(self, max_age_s: float = MAX_TTL_S) -> None:
        """Remove this store's files untouched for ``max_age_s`` (bounded scan). Never raises."""
        if not self._directory_ok():
            return
        cutoff = self._clock() - max_age_s
        try:
            with os.scandir(self._directory) as scan:
                for count, entry in enumerate(scan):
                    if count >= _PURGE_SCAN_LIMIT:
                        break
                    name = entry.name
                    if _STORE_FILE.fullmatch(name) is None and not name.startswith(_TEMP_PREFIX):
                        continue
                    # Lock files are owned by writers; purge must never unlink one.
                    if name.endswith(".json.lock"):
                        continue
                    with contextlib.suppress(OSError):
                        st = entry.stat(follow_symlinks=False)
                        if stat.S_ISREG(st.st_mode) and _private(st) and st.st_mtime < cutoff:
                            if name.endswith(".json"):
                                # Serialize with add_snapshot and re-stat after acquiring
                                # the lock so a fresh replacement cannot be purged.
                                path = Path(entry.path)
                                with self._locked(path):
                                    current = os.lstat(path)
                                    if (
                                        stat.S_ISREG(current.st_mode)
                                        and _private(current)
                                        and current.st_mtime < cutoff
                                    ):
                                        self._remove(path)
                            else:
                                os.unlink(entry.path)
        except OSError:
            return
