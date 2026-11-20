from __future__ import annotations

import os
import socket
import time
from pathlib import Path

import pytest

from mcp_security_proxy.escalation import ipc_posix as ipc
from mcp_security_proxy.escalation.ipc_frames import receive, send

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(os.name != "posix", reason="POSIX ownership and Unix sockets"),
]


@pytest.fixture
def private(tmp_path: Path) -> Path:
    path = tmp_path / "private"
    with ipc.private_directory(path, create=True):
        pass
    return path


def test_private_file_atomic_exclusive_roundtrip(private: Path) -> None:
    path = private / "instance.json"
    ipc.write_private(path, b"fixture")
    assert ipc.read_private(path) == b"fixture"
    with pytest.raises(FileExistsError):
        ipc.write_private(path, b"replacement")
    assert ipc.read_private(path) == b"fixture"
    assert list(private.iterdir()) == [path]


@pytest.mark.parametrize("mode", [0o777, 0o755, 0o750])
def test_nonprivate_directory_rejected(private: Path, mode: int) -> None:
    private.chmod(mode)
    with pytest.raises(PermissionError), ipc.private_directory(private):
        pass


def test_symlink_directory_and_parent_rejected(private: Path, tmp_path: Path) -> None:
    link = tmp_path / "link"
    link.symlink_to(private, target_is_directory=True)
    with pytest.raises(OSError, match=r"."), ipc.private_directory(link):
        pass
    (private / "child").mkdir(mode=0o700)
    with pytest.raises(OSError, match=r"."), ipc.private_directory(link / "child"):
        pass


@pytest.mark.parametrize("kind", ["symlink", "hardlink", "fifo", "directory", "public"])
def test_unsafe_file_rejected(private: Path, kind: str) -> None:
    path, original = private / "unsafe", private / "original"
    ipc.write_private(original, b"fixture")
    if kind == "symlink":
        path.symlink_to(original)
    elif kind == "hardlink":
        path.hardlink_to(original)
    elif kind == "fifo":
        os.mkfifo(path, 0o600)
    elif kind == "directory":
        path.mkdir(mode=0o700)
    else:
        ipc.write_private(path, b"fixture")
        path.chmod(0o644)
    with pytest.raises(OSError, match=r"."):
        ipc.read_private(path)


def test_socket_mode_peer_identity_frames_and_cleanup(private: Path) -> None:
    path = private / "ipc.sock"
    with ipc.PosixSocket.create(path) as server:
        assert path.stat().st_mode & 0o777 == 0o600
        with (
            ipc.PosixSocket.connect(path, deadline=time.monotonic() + 2) as client,
            server.accept(deadline=time.monotonic() + 2) as accepted,
        ):
            send(client, {"version": 2}, deadline=time.monotonic() + 2)
            assert receive(accepted, deadline=time.monotonic() + 2) == {"version": 2}
    assert not path.exists()


def test_existing_socket_not_removed(private: Path) -> None:
    path = private / "ipc.sock"
    with ipc.PosixSocket.create(path), pytest.raises(OSError, match=r"."):
        ipc.PosixSocket.create(path)
    assert not path.exists()


def test_cleanup_preserves_replacement(private: Path) -> None:
    path = private / "ipc.sock"
    server = ipc.PosixSocket.create(path)
    path.unlink()
    path.write_bytes(b"replacement")
    server.close()
    assert path.read_bytes() == b"replacement"


def test_wrong_peer_uid_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    if not hasattr(socket, "SO_PEERCRED"):
        pytest.skip("Linux SO_PEERCRED proof")
    first, second = socket.socketpair()
    with first, second:
        actual_uid = os.geteuid()
        monkeypatch.setattr(os, "geteuid", lambda: actual_uid + 1)
        with pytest.raises(PermissionError):
            ipc.verify_peer(second)


def test_socket_read_timeout(private: Path) -> None:
    with ipc.PosixSocket.create(private / "ipc.sock") as server, pytest.raises(TimeoutError):
        server.accept(deadline=time.monotonic() + 0.03)
