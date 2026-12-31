"""POSIX socket and private-file primitives for terminal approval (ADR-0012).

Callers manage activation and approval state.
"""

from __future__ import annotations

import contextlib
import math
import os
import secrets
import socket
import stat
import struct
import sys
import time
from collections.abc import Iterator
from pathlib import Path
from types import ModuleType

MAX_BYTES = 1 << 20


def _constant(module: ModuleType, name: str) -> int:
    # Missing no-follow/Unix-socket support is an error, never a zero-flag fallback.
    return int(getattr(module, name))


def _uid() -> int:
    if sys.platform == "win32":
        raise OSError("POSIX IPC unavailable")
    return os.geteuid()


def _private(info: os.stat_result, *, directory: bool) -> None:
    kind = stat.S_ISDIR if directory else stat.S_ISREG
    mode = 0o700 if directory else 0o600
    if (
        not kind(info.st_mode)
        or info.st_uid != _uid()
        or stat.S_IMODE(info.st_mode) != mode
        or (not directory and info.st_nlink != 1)
    ):
        raise PermissionError("Unprotected IPC file")


@contextlib.contextmanager
def private_directory(path: Path, *, create: bool = False) -> Iterator[int]:
    """Walk using no-follow directory handles; reject untrusted writable ancestors."""
    if os.name != "posix":
        raise OSError("POSIX IPC unavailable")
    path = Path(os.path.abspath(path))
    flags = os.O_RDONLY | _constant(os, "O_DIRECTORY") | _constant(os, "O_NOFOLLOW")
    descriptor = os.open(path.anchor, flags)
    try:
        for index, part in enumerate(path.parts[1:]):
            last = index == len(path.parts) - 2
            if last and create:
                with contextlib.suppress(FileExistsError):
                    os.mkdir(part, 0o700, dir_fd=descriptor)
            child = os.open(part, flags, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = child
            info = os.fstat(descriptor)
            if last:
                _private(info, directory=True)
            elif info.st_uid not in {0, _uid()} or (
                info.st_mode & 0o022 and not (info.st_uid == 0 and info.st_mode & stat.S_ISVTX)
            ):
                raise PermissionError("Untrusted IPC parent")
        _private(os.fstat(descriptor), directory=True)
        yield descriptor
    finally:
        os.close(descriptor)


def read_private(path: Path) -> bytes:
    with private_directory(path.parent) as directory:
        descriptor = os.open(
            path.name,
            os.O_RDONLY | _constant(os, "O_NOFOLLOW") | _constant(os, "O_NONBLOCK"),
            dir_fd=directory,
        )
        try:
            info = os.fstat(descriptor)
            _private(info, directory=False)
            if not 0 < info.st_size <= MAX_BYTES:
                raise ValueError("IPC file size")
            with os.fdopen(descriptor, "rb", closefd=False) as stream:
                data = stream.read(MAX_BYTES + 1)
            if len(data) != info.st_size:
                raise OSError("Changed IPC file")
            return data
        finally:
            os.close(descriptor)


def write_private(path: Path, data: bytes) -> None:
    """Publish a fully written private file by an exclusive, atomic hard link."""
    if not 0 < len(data) <= MAX_BYTES:
        raise ValueError("IPC file size")
    temporary = f".{secrets.token_hex(16)}.tmp"
    with private_directory(path.parent) as directory:
        descriptor = os.open(
            temporary,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | _constant(os, "O_NOFOLLOW"),
            0o600,
            dir_fd=directory,
        )
        try:
            try:
                _private(os.fstat(descriptor), directory=False)
                with os.fdopen(descriptor, "wb", closefd=False) as stream:
                    stream.write(data)
                    stream.flush()
                    os.fsync(descriptor)
            finally:
                os.close(descriptor)
            os.link(
                temporary,
                path.name,
                src_dir_fd=directory,
                dst_dir_fd=directory,
                follow_symlinks=False,
            )
        finally:
            os.unlink(temporary, dir_fd=directory)


def verify_peer(connection: socket.socket) -> None:
    """Check effective peer UID when the OS exposes it; never guess an identity."""
    if hasattr(socket, "SO_PEERCRED"):
        _, uid, _ = struct.unpack(
            "3i", connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
        )
    elif hasattr(connection, "getpeereid"):
        uid, _ = connection.getpeereid()
    else:
        raise OSError("IPC peer identity unavailable")
    if uid != _uid():
        raise PermissionError("Unexpected endpoint identity")


def _socket_info(path: Path) -> os.stat_result:
    info = path.lstat()
    if (
        not stat.S_ISSOCK(info.st_mode)
        or info.st_uid != _uid()
        or stat.S_IMODE(info.st_mode) != 0o600
    ):
        raise PermissionError("Unprotected IPC socket")
    return info


class PosixSocket:
    """Private Unix socket; no TCP fallback; only removes its own bound inode."""

    def __init__(
        self,
        connection: socket.socket,
        path: Path | None = None,
        identity: tuple[int, int] | None = None,
    ) -> None:
        self.connection, self.path, self.identity = connection, path, identity

    @classmethod
    def create(cls, path: Path) -> PosixSocket:
        with private_directory(path.parent):
            connection = socket.socket(_constant(socket, "AF_UNIX"), socket.SOCK_STREAM)
            identity = None
            try:
                connection.bind(str(path))  # exclusive: never unlink a pre-existing endpoint
                info = path.lstat()
                identity = (info.st_dev, info.st_ino)
                path.chmod(0o600)
                _socket_info(path)
                connection.listen(1)
                return cls(connection, path, identity)
            except BaseException:
                connection.close()
                if identity is not None:
                    cls._remove_owned(path, identity)
                raise

    @classmethod
    def connect(cls, path: Path, *, deadline: float) -> PosixSocket:
        with private_directory(path.parent):
            before = _socket_info(path)
            connection = socket.socket(_constant(socket, "AF_UNIX"), socket.SOCK_STREAM)
            try:
                connection.settimeout(_remaining(deadline))
                connection.connect(str(path))
                verify_peer(connection)  # before any application data/token disclosure
                after = _socket_info(path)
                if (before.st_dev, before.st_ino) != (after.st_dev, after.st_ino):
                    raise PermissionError("Changed IPC endpoint")
                return cls(connection)
            except BaseException:
                connection.close()
                raise

    def accept(self, *, deadline: float) -> PosixSocket:
        self.connection.settimeout(_remaining(deadline))
        connection, _ = self.connection.accept()
        try:
            verify_peer(connection)
            return PosixSocket(connection)
        except BaseException:
            connection.close()
            raise

    def read(self, size: int, *, deadline: float) -> bytes:
        if not 0 < size <= MAX_BYTES:
            raise ValueError("IPC read size")
        self.connection.settimeout(_remaining(deadline))
        data = self.connection.recv(size)
        if not data:
            raise EOFError("IPC closed")
        return data

    def write(self, data: bytes, *, deadline: float) -> None:
        if not 0 < len(data) <= MAX_BYTES:
            raise ValueError("IPC write size")
        self.connection.settimeout(_remaining(deadline))
        self.connection.sendall(data)

    @staticmethod
    def _remove_owned(path: Path, identity: tuple[int, int]) -> None:
        with contextlib.suppress(FileNotFoundError):
            info = path.lstat()
            if (info.st_dev, info.st_ino) == identity:
                path.unlink()

    def close(self) -> None:
        self.connection.close()
        if self.path is not None and self.identity is not None:
            with private_directory(self.path.parent):
                self._remove_owned(self.path, self.identity)
            self.path, self.identity = None, None

    def __enter__(self) -> PosixSocket:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()


def _remaining(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if not math.isfinite(remaining) or remaining <= 0:
        raise TimeoutError("IPC deadline")
    return remaining
