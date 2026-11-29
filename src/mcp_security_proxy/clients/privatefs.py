"""User-only directories and files for backups and protected state (ADR-0016 decision 8).

Backups and ``protected.json`` hold environment values, which may be secrets, so on POSIX
directories are created ``0700`` and files ``0600``, and a file or directory that another user
owns or could write is refused when read (it could have been tampered with, and restore writes
its contents back into a client configuration). On Windows they rely on the user profile
directory, as in Phase 4 (``intent/store.py``, whose pattern this copies: ``clients`` may import
only ``core``).

Writes are atomic: a temporary file in the same directory, flushed and fsynced, then
``os.replace``. A failed write removes its temporary file and leaves the target untouched.
Every function takes its path explicitly; nothing here derives a location from the environment.
"""

from __future__ import annotations

import contextlib
import os
import stat
import sys
import tempfile
from pathlib import Path

__all__ = [
    "DEFAULT_MAX_BYTES",
    "TEMP_PREFIX",
    "PrivateFileError",
    "atomic_write_private",
    "check_private_dir",
    "ensure_private_dir",
    "read_private",
]

# Larger than any client configuration file or state file this package writes.
DEFAULT_MAX_BYTES = 64 * 1024 * 1024
TEMP_PREFIX = ".tmp-"


class PrivateFileError(OSError):
    """A private file or directory is missing its protections or is not what it should be.

    Messages are fixed text and never contain file contents.
    """


def _private(st: os.stat_result) -> bool:
    """POSIX: owned by the current user with no group or other access. Windows: always."""
    if sys.platform == "win32":
        return True
    return st.st_uid == os.geteuid() and not st.st_mode & 0o077


def ensure_private_dir(path: Path) -> Path:
    """Create ``path`` (and missing parents) and make it user-only on POSIX.

    An existing directory owned by this user with group or other bits set is tightened to
    ``0700``. A symbolic link, a non-directory or a directory owned by another user raises
    ``PrivateFileError``.
    """
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    st = os.lstat(path)
    if not stat.S_ISDIR(st.st_mode):
        raise PrivateFileError("private directory is not a directory")
    if sys.platform == "win32":
        return path
    if st.st_uid != os.geteuid():
        raise PrivateFileError("private directory is owned by another user")
    if st.st_mode & 0o077:
        os.chmod(path, 0o700)
    return path


def check_private_dir(path: Path) -> None:
    """Raise ``PrivateFileError`` unless ``path`` is a real, user-only directory.

    A missing directory raises ``FileNotFoundError``.
    """
    st = os.lstat(path)
    if not stat.S_ISDIR(st.st_mode):
        raise PrivateFileError("private directory is not a directory")
    if not _private(st):
        raise PrivateFileError("private directory is accessible to other users")


def read_private(path: Path, max_bytes: int = DEFAULT_MAX_BYTES) -> bytes:
    """Read a user-only regular file without following a final symbolic link.

    Raises ``FileNotFoundError`` if it does not exist and ``PrivateFileError`` if its directory
    or the file is accessible to other users, it is not a regular file, or it is larger than
    ``max_bytes``.
    """
    check_private_dir(path.parent)
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    if sys.platform == "win32" and path.is_symlink():
        raise PrivateFileError("private file is not a regular file")
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        raise
    except OSError as exc:
        # O_NOFOLLOW on a symbolic link fails with ELOOP (or EMLINK on some BSDs).
        raise PrivateFileError("private file cannot be opened") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise PrivateFileError("private file is not a regular file")
        if not _private(st):
            raise PrivateFileError("private file is accessible to other users")
        if st.st_size > max_bytes:
            raise PrivateFileError("private file is too large")
        chunks: list[bytes] = []
        size = 0
        while size <= max_bytes:
            chunk = os.read(fd, max_bytes + 1 - size)
            if not chunk:
                break
            chunks.append(chunk)
            size += len(chunk)
    finally:
        os.close(fd)
    if size > max_bytes:
        raise PrivateFileError("private file is too large")
    return b"".join(chunks)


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


def atomic_write_private(path: Path, data: bytes) -> None:
    """Replace ``path`` with ``data`` atomically; the file is ``0600`` on POSIX.

    The parent directory must already exist (see ``ensure_private_dir``). On any failure the
    temporary file is removed and ``path`` keeps its previous contents.
    """
    # mkstemp creates the file 0600 on POSIX, exclusively, in the target directory, so the
    # final os.replace stays on one file system.
    fd, temporary = tempfile.mkstemp(dir=path.parent, prefix=TEMP_PREFIX, suffix=".part")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(temporary)
        raise
    _fsync_directory(path.parent)
