"""Real Windows APIs, exclusively pytest-owned directories and random pipes."""

from __future__ import annotations

import ctypes
import os
import secrets
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from mcp_security_proxy.escalation.ipc_windows import (
    PIPE_PREFIX,
    WindowsAccess,
    WindowsPipe,
    _Attributes,
)

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(os.name != "nt", reason="Windows IPC APIs"),
]


@pytest.fixture
def access() -> WindowsAccess:
    return WindowsAccess()


def name() -> str:
    return PIPE_PREFIX + secrets.token_hex(16)


def test_private_directory_file_roundtrip_and_exclusive_publish(
    access: WindowsAccess, tmp_path: Path
) -> None:
    directory = tmp_path / "private"
    with access.private_directory(directory, create=True):
        path = directory / "instance.json"
        access.write_private(path, b'{"test_only":true}')
        assert access.read_private(path) == b'{"test_only":true}'
        with pytest.raises(OSError, match=r"."):
            access.write_private(path, b"replacement")
        assert access.read_private(path) == b'{"test_only":true}'
        assert sorted(p.name for p in directory.iterdir()) == ["instance.json"]


def test_inherited_profile_acl_is_not_accepted(access: WindowsAccess, tmp_path: Path) -> None:
    directory = tmp_path / "ordinary"
    directory.mkdir()
    with pytest.raises(PermissionError), access.private_directory(directory):
        pass


def test_inherited_file_acl_is_not_accepted(access: WindowsAccess, tmp_path: Path) -> None:
    directory = tmp_path / "private"
    with access.private_directory(directory, create=True):
        path = directory / "bad.json"
        path.write_bytes(b"not a protected file")
        with pytest.raises(PermissionError):
            access.read_private(path)


def test_hardlink_is_rejected(access: WindowsAccess, tmp_path: Path) -> None:
    directory = tmp_path / "private"
    with access.private_directory(directory, create=True):
        original = directory / "original.json"
        access.write_private(original, b"fixture")
        linked = directory / "linked.json"
        linked.hardlink_to(original)
        with pytest.raises(PermissionError):
            access.read_private(linked)
        with pytest.raises(PermissionError):
            access.read_private(original)


def test_reparse_directory_and_file_are_rejected(access: WindowsAccess, tmp_path: Path) -> None:
    directory, link = tmp_path / "private", tmp_path / "link"
    with access.private_directory(directory, create=True):
        original = directory / "original.json"
        access.write_private(original, b"fixture")
        try:
            link.symlink_to(directory, target_is_directory=True)
        except OSError as error:
            if error.winerror == 1314:
                pytest.skip("Host does not permit test-owned symlink creation")
            raise
        with pytest.raises(PermissionError), access.private_directory(link):
            pass
        linked = directory / "linked.json"
        linked.symlink_to(original)
        with pytest.raises(PermissionError):
            access.read_private(linked)


def test_network_discovery_drive_rejected(
    access: WindowsAccess, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(access.k, "GetDriveTypeW", lambda path: 4)  # DRIVE_REMOTE
    with pytest.raises(PermissionError, match="local"), access.private_directory(tmp_path):
        pass


def test_locked_directory_cannot_be_renamed(access: WindowsAccess, tmp_path: Path) -> None:
    directory = tmp_path / "private"
    with access.private_directory(directory, create=True), pytest.raises(OSError, match=r"."):
        directory.rename(tmp_path / "moved")


@pytest.mark.parametrize("size", [0, (1 << 20) + 1])
def test_file_size_bound(access: WindowsAccess, tmp_path: Path, size: int) -> None:
    with pytest.raises(ValueError, match=r"."):
        access.write_private(tmp_path / "unused", b"x" * size)


def test_pipe_is_first_instance_and_reusable_after_close(access: WindowsAccess) -> None:
    endpoint = name()
    with WindowsPipe.create(access, endpoint):
        with pytest.raises(OSError, match=r".") as error:
            WindowsPipe.create(access, endpoint)
        assert error.value.winerror in {5, 231}  # first-instance or max-instances refusal
    with WindowsPipe.create(access, endpoint):
        pass


def test_first_instance_refuses_preexisting_namespace_even_with_capacity(
    access: WindowsAccess,
) -> None:
    endpoint = name()
    with access.attributes() as attributes:
        handle = access.handle(
            access.k.CreateNamedPipeW(
                endpoint, 3, 8, 255, 4096, 4096, 1000, ctypes.byref(attributes)
            )
        )
    try:
        with pytest.raises(OSError, match=r".") as error:
            WindowsPipe.create(access, endpoint)
        assert error.value.winerror == 5  # capacity remains; FIRST_INSTANCE rejects it
    finally:
        access.k.CloseHandle(handle)


@pytest.mark.parametrize(
    "endpoint",
    [
        "tcp://127.0.0.1:9999",
        "\\\\remote\\pipe\\name",
        "\\\\.\\pipe\\other",
        PIPE_PREFIX + "a" * 31,
        PIPE_PREFIX + "a" * 33,
        PIPE_PREFIX + "a" * 31 + "\\",
    ],
)
def test_nonlocal_or_unexpected_endpoint_rejected(access: WindowsAccess, endpoint: str) -> None:
    with pytest.raises(ValueError, match=r"."):
        WindowsPipe.connect(access, endpoint, deadline=time.monotonic() + 2)
    with pytest.raises(ValueError, match=r"."):
        WindowsPipe.create(access, endpoint)


def test_verified_connection_duplex_and_disconnect(access: WindowsAccess) -> None:
    endpoint = name()
    with WindowsPipe.create(access, endpoint) as server, ThreadPoolExecutor(max_workers=1) as pool:
        accepting = pool.submit(server.accept, deadline=time.monotonic() + 5)
        with WindowsPipe.connect(access, endpoint, deadline=time.monotonic() + 2) as client:
            accepting.result(timeout=6)
            client.write(b"test-only-token", deadline=time.monotonic() + 2)
            assert server.read(128, deadline=time.monotonic() + 2) == b"test-only-token"
            server.write(b"reply", deadline=time.monotonic() + 2)
            assert client.read(128, deadline=time.monotonic() + 2) == b"reply"
        server.disconnect()
        accepting = pool.submit(server.accept, deadline=time.monotonic() + 5)
        with WindowsPipe.connect(access, endpoint, deadline=time.monotonic() + 2):
            accepting.result(timeout=6)


def test_server_identity_failure_before_any_token_write(
    access: WindowsAccess, monkeypatch: pytest.MonkeyPatch
) -> None:
    endpoint = name()
    with WindowsPipe.create(access, endpoint):
        monkeypatch.setattr(access, "process_sid", lambda process: "S-1-0-0")
        writes = []
        monkeypatch.setattr(access.k, "WriteFile", lambda *args: writes.append(args))
        with pytest.raises(PermissionError, match="identity"):
            WindowsPipe.connect(access, endpoint, deadline=time.monotonic() + 2)
        assert not writes


def test_default_pipe_acl_is_refused_before_token_disclosure(access: WindowsAccess) -> None:
    endpoint = name()
    handle = access.handle(
        access.k.CreateNamedPipeW(endpoint, 0x40080003, 8, 1, 4096, 4096, 1000, None)
    )
    try:
        # Windows may reject the descriptor query before the proxy inspects the ACL.
        with pytest.raises(OSError, match=r"."):
            WindowsPipe.connect(access, endpoint, deadline=time.monotonic() + 2)
    finally:
        access.k.CloseHandle(handle)


def test_pipe_with_nonconforming_owner_ace_is_refused(access: WindowsAccess) -> None:
    endpoint = name()
    descriptor = ctypes.c_void_p()
    # Grant the owner enough access to connect and read the ACL, but omit full access.
    sddl = f"O:{access.sid}G:{access.sid}D:P(A;;FRFW;;;{access.sid})"
    access.check(
        access.a.ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl, 1, ctypes.byref(descriptor), None
        )
    )
    try:
        attributes = _Attributes(ctypes.sizeof(_Attributes), descriptor, False)
        handle = access.handle(
            access.k.CreateNamedPipeW(
                endpoint, 0x40080003, 8, 1, 4096, 4096, 1000, ctypes.byref(attributes)
            )
        )
    finally:
        access.k.LocalFree(descriptor)
    try:
        with (
            pytest.raises(PermissionError, match=r"^Unexpected IPC ACE$"),
            WindowsPipe.connect(access, endpoint, deadline=time.monotonic() + 2),
        ):
            pass
    finally:
        access.k.CloseHandle(handle)


def test_accept_and_read_deadlines_cancel_pending_io(access: WindowsAccess) -> None:
    endpoint = name()
    with WindowsPipe.create(access, endpoint) as server:
        with pytest.raises(TimeoutError):
            server.accept(deadline=time.monotonic() + 0.03)
        with WindowsPipe.connect(access, endpoint, deadline=time.monotonic() + 2) as client:
            server.accept(deadline=time.monotonic() + 2)
            with pytest.raises(TimeoutError):
                server.read(100, deadline=time.monotonic() + 0.03)
            client.write(b"after cancellation", deadline=time.monotonic() + 2)
            assert server.read(100, deadline=time.monotonic() + 2) == b"after cancellation"


def test_server_creation_uses_remote_rejection_and_protected_acl(
    access: WindowsAccess, monkeypatch: pytest.MonkeyPatch
) -> None:
    original = access.k.CreateNamedPipeW
    seen = []

    def record(*args: object) -> object:
        seen.append(args)
        return original(*args)

    monkeypatch.setattr(access.k, "CreateNamedPipeW", record)
    with WindowsPipe.create(access, name()) as pipe:
        access.verify(pipe.handle)  # real descriptor, not just the requested SDDL
    assert seen[0][1] & 0x00080000  # FILE_FLAG_FIRST_PIPE_INSTANCE
    assert seen[0][2] == 8  # PIPE_REJECT_REMOTE_CLIENTS
    assert seen[0][3] == 1


def test_invalid_or_unqueryable_handle_fails_closed(access: WindowsAccess) -> None:
    with pytest.raises(OSError, match=r"."):
        access.verify(ctypes.c_void_p(-1).value)


def test_busy_pipe_connection_deadline(access: WindowsAccess) -> None:
    endpoint = name()
    with (
        WindowsPipe.create(access, endpoint),
        WindowsPipe.connect(access, endpoint, deadline=time.monotonic() + 2),
        pytest.raises(TimeoutError),
    ):
        WindowsPipe.connect(access, endpoint, deadline=time.monotonic() + 0.03)
