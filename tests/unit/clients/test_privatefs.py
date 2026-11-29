"""User-only directories and atomic private writes (ADR-0016 decision 8)."""

from __future__ import annotations

import os
import stat
import sys
from pathlib import Path

import pytest

from mcp_security_proxy.clients import privatefs
from mcp_security_proxy.clients.privatefs import (
    PrivateFileError,
    atomic_write_private,
    check_private_dir,
    ensure_private_dir,
    read_private,
)

POSIX_ONLY = pytest.mark.skipif(sys.platform == "win32", reason="POSIX permissions")


def _mode(path: Path) -> int:
    return stat.S_IMODE(os.lstat(path).st_mode)


def test_ensure_private_dir_creates_parents(tmp_path: Path) -> None:
    target = tmp_path / "a" / "b"
    assert ensure_private_dir(target) == target
    assert target.is_dir()
    ensure_private_dir(target)  # idempotent


def test_ensure_private_dir_refuses_a_file(tmp_path: Path) -> None:
    target = tmp_path / "file"
    target.write_bytes(b"")
    with pytest.raises(FileExistsError):
        ensure_private_dir(target)


def test_atomic_write_round_trip(tmp_path: Path) -> None:
    target = tmp_path / "state.json"
    atomic_write_private(target, b"one")
    atomic_write_private(target, b"two")
    assert read_private(target) == b"two"
    assert [p.name for p in tmp_path.iterdir()] == ["state.json"]


def test_failed_write_leaves_target_and_no_temp_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "state.json"
    atomic_write_private(target, b"original")

    def broken_replace(src: object, dst: object) -> None:
        raise OSError("simulated failure")

    monkeypatch.setattr(privatefs.os, "replace", broken_replace)
    with pytest.raises(OSError, match="simulated"):
        atomic_write_private(target, b"new")
    monkeypatch.undo()
    assert target.read_bytes() == b"original"
    assert [p.name for p in tmp_path.iterdir()] == ["state.json"]


def test_failed_fsync_leaves_no_temp_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    target = tmp_path / "state.json"

    def broken_fsync(fd: int) -> None:
        raise OSError("simulated fsync failure")

    monkeypatch.setattr(privatefs.os, "fsync", broken_fsync)
    with pytest.raises(OSError, match="simulated"):
        atomic_write_private(target, b"new")
    monkeypatch.undo()
    assert list(tmp_path.iterdir()) == []


def test_read_missing_file_raises_file_not_found(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        read_private(tmp_path / "missing")


def test_read_missing_directory_raises_file_not_found(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        read_private(tmp_path / "missing" / "file")


def test_read_refuses_a_directory(tmp_path: Path) -> None:
    (tmp_path / "sub").mkdir()
    with pytest.raises(PrivateFileError):
        read_private(tmp_path / "sub")


def test_read_refuses_oversized_file(tmp_path: Path) -> None:
    target = tmp_path / "big"
    atomic_write_private(target, b"x" * 11)
    assert read_private(target, max_bytes=11) == b"x" * 11
    with pytest.raises(PrivateFileError, match="too large"):
        read_private(target, max_bytes=10)


def test_read_refuses_symlink(tmp_path: Path) -> None:
    real = tmp_path / "real"
    atomic_write_private(real, b"data")
    link = tmp_path / "link"
    try:
        link.symlink_to(real)
    except OSError:
        pytest.skip("symbolic links are not available")
    with pytest.raises(PrivateFileError):
        read_private(link)


@POSIX_ONLY
def test_posix_modes(tmp_path: Path) -> None:
    directory = ensure_private_dir(tmp_path / "data")
    target = directory / "state.json"
    atomic_write_private(target, b"{}")
    assert _mode(directory) == 0o700
    assert _mode(target) == 0o600


@POSIX_ONLY
def test_posix_loose_directory_is_tightened(tmp_path: Path) -> None:
    directory = tmp_path / "data"
    directory.mkdir()
    directory.chmod(0o755)
    ensure_private_dir(directory)
    assert _mode(directory) == 0o700


@POSIX_ONLY
def test_posix_read_refuses_loose_file(tmp_path: Path) -> None:
    directory = ensure_private_dir(tmp_path / "data")
    target = directory / "state.json"
    atomic_write_private(target, b"{}")
    target.chmod(0o664)
    with pytest.raises(PrivateFileError, match="other users"):
        read_private(target)


@POSIX_ONLY
def test_posix_read_refuses_loose_directory(tmp_path: Path) -> None:
    directory = ensure_private_dir(tmp_path / "data")
    target = directory / "state.json"
    atomic_write_private(target, b"{}")
    directory.chmod(0o777)
    with pytest.raises(PrivateFileError, match="other users"):
        check_private_dir(directory)
    with pytest.raises(PrivateFileError):
        read_private(target)
