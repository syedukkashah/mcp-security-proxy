"""Atomic configuration writes and the run lock (Phase 5 plan 4.8, ADR-0016 decision 7)."""

from __future__ import annotations

import hashlib
import os
import stat
import sys
from pathlib import Path

import pytest

from mcp_security_proxy.clients import fileio
from mcp_security_proxy.clients.fileio import (
    LOCK_NAME,
    ConfigChangedError,
    LockHeldError,
    VerifyError,
    WriteRefusedError,
    read_config,
    run_lock,
    write_config,
)

posix_only = pytest.mark.skipif(sys.platform == "win32", reason="POSIX mode bits")


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _config(tmp_path: Path, data: bytes = b'{\n  "a": 1\n}') -> Path:
    path = tmp_path / "conf dir" / "config.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return path


def _leftovers(directory: Path) -> list[str]:
    return [p.name for p in directory.iterdir() if p.name.endswith(".part")]


# --- run lock ------------------------------------------------------------------------------------


def test_lock_is_created_and_released(tmp_path: Path) -> None:
    state = tmp_path / "state"
    with run_lock(state) as lock:
        assert lock == state / LOCK_NAME
        assert lock.exists()
    assert not lock.exists()


def test_lock_contention_names_the_lock(tmp_path: Path) -> None:
    with run_lock(tmp_path) as lock:
        with pytest.raises(LockHeldError) as caught, run_lock(tmp_path):
            pass
        assert str(lock) in str(caught.value)
        assert "delete that file" in str(caught.value)
        assert lock.exists()  # the failed attempt leaves the holder's lock alone
    assert not lock.exists()


def test_stale_lock_is_reported_not_taken_over(tmp_path: Path) -> None:
    (tmp_path / LOCK_NAME).write_bytes(b"12345 2026-01-01T00:00:00+00:00 dead\n")
    with pytest.raises(LockHeldError, match="crash"), run_lock(tmp_path):
        pass
    assert (tmp_path / LOCK_NAME).exists()


def test_lock_is_released_on_error(tmp_path: Path) -> None:
    with pytest.raises(RuntimeError), run_lock(tmp_path):
        raise RuntimeError("boom")
    assert not (tmp_path / LOCK_NAME).exists()


def test_lock_replaced_by_someone_else_is_not_removed(tmp_path: Path) -> None:
    with run_lock(tmp_path) as lock:
        lock.write_bytes(b"another run\n")
    assert lock.read_bytes() == b"another run\n"


# --- write_config --------------------------------------------------------------------------------


def test_write_replaces_and_verifies(tmp_path: Path) -> None:
    path = _config(tmp_path)
    raw, digest = read_config(path)
    write_config(path, digest, b'{\n  "a": 2\n}')
    assert path.read_bytes() == b'{\n  "a": 2\n}'
    assert _leftovers(path.parent) == []
    assert raw == b'{\n  "a": 1\n}'


def test_change_before_write_is_never_overwritten(tmp_path: Path) -> None:
    path = _config(tmp_path)
    _, digest = read_config(path)
    path.write_bytes(b"client wrote this")
    with pytest.raises(ConfigChangedError):
        write_config(path, digest, b"ours")
    assert path.read_bytes() == b"client wrote this"
    assert _leftovers(path.parent) == []


def test_change_between_read_and_replace_is_never_overwritten(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = _config(tmp_path)
    _, digest = read_config(path)
    real_fsync = os.fsync

    def fsync_then_client_writes(fd: int) -> None:
        real_fsync(fd)
        path.write_bytes(b"client wrote this meanwhile")

    monkeypatch.setattr(fileio.os, "fsync", fsync_then_client_writes)
    with pytest.raises(ConfigChangedError):
        write_config(path, digest, b"ours")
    assert path.read_bytes() == b"client wrote this meanwhile"
    assert _leftovers(path.parent) == []


def test_verify_failure_is_reported(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = _config(tmp_path)
    _, digest = read_config(path)
    real_replace = os.replace

    def replace_then_clobber(src: str, dst: Path) -> None:
        real_replace(src, dst)
        Path(dst).write_bytes(b"clobbered")

    monkeypatch.setattr(fileio.os, "replace", replace_then_clobber)
    with pytest.raises(VerifyError):
        write_config(path, digest, b"ours")


def test_missing_file(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        write_config(tmp_path / "nope.json", _sha(b""), b"x")


def test_directory_is_refused(tmp_path: Path) -> None:
    with pytest.raises(WriteRefusedError, match="regular file"):
        write_config(tmp_path, _sha(b""), b"x")


def test_symbolic_link_is_followed(tmp_path: Path) -> None:
    target = _config(tmp_path)
    link = tmp_path / "link.json"
    try:
        link.symlink_to(target)
    except OSError:
        pytest.skip("symbolic links need extra rights on this system")
    raw, digest = read_config(link)
    assert raw == target.read_bytes()
    write_config(link, digest, b"new")
    assert link.is_symlink()
    assert target.read_bytes() == b"new"
    assert _leftovers(target.parent) == []
    assert _leftovers(tmp_path) == []


def test_hard_link_is_refused(tmp_path: Path) -> None:
    path = _config(tmp_path)
    other = tmp_path / "other-name.json"
    os.link(path, other)
    with pytest.raises(WriteRefusedError, match="hard-linked"):
        write_config(path, _sha(path.read_bytes()), b"new")
    assert path.read_bytes() == other.read_bytes() == b'{\n  "a": 1\n}'


def test_read_only_file_is_refused(tmp_path: Path) -> None:
    path = _config(tmp_path)
    path.chmod(stat.S_IREAD)
    try:
        with pytest.raises(WriteRefusedError, match="read-only"):
            write_config(path, _sha(path.read_bytes()), b"new")
        assert path.read_bytes() == b'{\n  "a": 1\n}'
    finally:
        path.chmod(stat.S_IREAD | stat.S_IWRITE)


@posix_only
@pytest.mark.parametrize("mode", [0o600, 0o644, 0o640])
def test_posix_mode_bits_are_kept(tmp_path: Path, mode: int) -> None:
    path = _config(tmp_path)
    path.chmod(mode)
    write_config(path, _sha(path.read_bytes()), b"new")
    assert stat.S_IMODE(path.stat().st_mode) == mode


@posix_only
def test_posix_mode_bits_are_kept_through_a_link(tmp_path: Path) -> None:
    target = _config(tmp_path)
    target.chmod(0o640)
    link = tmp_path / "link.json"
    link.symlink_to(target)
    write_config(link, _sha(target.read_bytes()), b"new")
    assert stat.S_IMODE(target.stat().st_mode) == 0o640
    assert link.is_symlink()
