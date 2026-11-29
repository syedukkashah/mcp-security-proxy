"""Writing client configuration files and the per-run lock (Phase 5 plan 4.8, ADR-0016 decision 7).

- **Run lock.** One ``O_EXCL`` lock file per ``protect``/``restore`` run in a state directory the
  caller names. It is never taken over automatically: a run waits for the user at prompts, so no
  age makes a lock stale. A lock left by a crashed run is reported with its path, and the user
  removes it.
- **Writes.** ``write_config`` re-reads the file just before ``os.replace`` and refuses with
  ``ConfigChangedError`` if its bytes are no longer the ones the plan was made from; the caller
  plans again (at most ``MAX_ATTEMPTS`` times) and never merges. The new bytes go to a temporary
  file in the same directory (flushed, fsynced, same POSIX mode bits), replace the file
  atomically and are read back to verify.
- **Links.** A symbolic link is followed and its target written, so the link stays a link. A
  hard-linked file (``st_nlink > 1``) is refused: replacing it would split it from its other
  names. A read-only file is refused.

Every path is explicit; nothing here derives a location from the environment. Messages are fixed
text plus a path, never file contents.
"""

from __future__ import annotations

import contextlib
import hashlib
import os
import secrets
import stat
import sys
import tempfile
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path

__all__ = [
    "LOCK_NAME",
    "MAX_ATTEMPTS",
    "ConfigChangedError",
    "ConfigWriteError",
    "LockHeldError",
    "VerifyError",
    "WriteRefusedError",
    "read_config",
    "run_lock",
    "write_config",
]

LOCK_NAME = "run.lock"
# How many times a caller plans a file again after ConfigChangedError before giving up.
MAX_ATTEMPTS = 3
_TEMP_PREFIX = ".mcp-security-proxy-"


class ConfigWriteError(OSError):
    """Base class: a configuration file was not written."""


class ConfigChangedError(ConfigWriteError):
    """The file changed since it was read; plan again from the new bytes, never merge."""


class WriteRefusedError(ConfigWriteError):
    """The file is of a kind that is never written (hard link, read-only, not a regular file)."""


class VerifyError(ConfigWriteError):
    """The file read back after the write does not hold the bytes written."""


class LockHeldError(ConfigWriteError):
    """Another run holds the lock, or a crashed run left it behind."""


# --- run lock ------------------------------------------------------------------------------------


@contextlib.contextmanager
def run_lock(state_dir: Path) -> Iterator[Path]:
    """Hold ``<state_dir>/run.lock`` for the duration of the ``with`` block.

    Creates ``state_dir`` if needed. Raises ``LockHeldError`` if the lock file exists. The lock is
    removed on exit, only if it is still the one this run created.
    """
    state_dir.mkdir(parents=True, exist_ok=True)
    lock = state_dir / LOCK_NAME
    token = f"{os.getpid()} {datetime.now(UTC).isoformat()} {secrets.token_hex(8)}\n".encode()
    try:
        fd = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0), 0o600)
    except FileExistsError:
        raise LockHeldError(
            f"another protect or restore run holds the lock {lock}; if no such run is active "
            "(for example after a crash), delete that file and try again"
        ) from None
    except PermissionError:
        # Windows reports a lock file pending deletion as access denied.
        raise LockHeldError(f"the lock {lock} is in use; try again") from None
    try:
        os.write(fd, token)
    finally:
        os.close(fd)
    try:
        yield lock
    finally:
        with contextlib.suppress(OSError):
            if lock.read_bytes() == token:
                lock.unlink()


# --- reading and writing -------------------------------------------------------------------------


def _target(path: Path) -> Path:
    """``path`` with symbolic links followed. Raises ``FileNotFoundError`` if it is missing."""
    return Path(os.path.realpath(path, strict=True))


def _check_writable(target: Path) -> os.stat_result:
    st = os.stat(target)
    if not stat.S_ISREG(st.st_mode):
        raise WriteRefusedError(f"{target} is not a regular file")
    if st.st_nlink > 1:
        raise WriteRefusedError(f"{target} is hard-linked; it is never replaced")
    if not st.st_mode & stat.S_IWUSR:
        raise WriteRefusedError(f"{target} is read-only")
    return st


def read_config(path: Path) -> tuple[bytes, str]:
    """The bytes of ``path`` (following symbolic links) and their SHA-256."""
    raw = _target(path).read_bytes()
    return raw, hashlib.sha256(raw).hexdigest()


def _fsync_directory(path: Path) -> None:
    """Persist a rename on POSIX. Windows cannot open a directory for fsync."""
    if sys.platform == "win32":
        return
    with contextlib.suppress(OSError):
        fd = os.open(path, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def write_config(path: Path, expected_sha256: str, new_bytes: bytes) -> None:
    """Replace the file at ``path`` with ``new_bytes`` if it still has ``expected_sha256``.

    Raises ``ConfigChangedError`` (nothing written) if the file's bytes changed,
    ``WriteRefusedError`` for a hard-linked, read-only or non-regular file, ``VerifyError`` if
    the bytes read back differ, and ``FileNotFoundError`` if the file is gone. A symbolic link is
    followed; its target is written.
    """
    target = _target(path)
    st = _check_writable(target)
    if hashlib.sha256(target.read_bytes()).hexdigest() != expected_sha256:
        raise ConfigChangedError(f"{target} changed since it was read")
    fd, temporary = tempfile.mkstemp(dir=target.parent, prefix=_TEMP_PREFIX, suffix=".part")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(new_bytes)
            handle.flush()
            os.fsync(handle.fileno())
        if sys.platform != "win32":
            os.chmod(temporary, stat.S_IMODE(st.st_mode))
        # The last look before the replace: a client that wrote the file meanwhile wins.
        _check_writable(target)
        if hashlib.sha256(target.read_bytes()).hexdigest() != expected_sha256:
            raise ConfigChangedError(f"{target} changed since it was read")
        os.replace(temporary, target)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(temporary)
        raise
    _fsync_directory(target.parent)
    if target.read_bytes() != new_bytes:
        raise VerifyError(f"{target} does not hold the bytes just written")
