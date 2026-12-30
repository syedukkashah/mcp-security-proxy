"""Intent records on disk: per-prompt snapshots (ADR-0013 §1, D18)."""

from __future__ import annotations

import errno
import json
import os
import stat
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace

import pytest

from mcp_security_proxy.intent import store as store_module
from mcp_security_proxy.intent.destinations import destination_digest
from mcp_security_proxy.intent.store import (
    MAX_DIGESTS,
    MAX_SNAPSHOTS,
    MAX_TTL_S,
    IntentStore,
    record_name,
)

POSIX_ONLY = pytest.mark.skipif(sys.platform == "win32", reason="POSIX permissions")
A = destination_digest("host", "a.example")
B = destination_digest("email", "b@b.example")
C = destination_digest("host", "c.example")


class Clock:
    def __init__(self, now: float = 1_000_000.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now


def _store(tmp_path: Path, clock: Clock | None = None) -> IntentStore:
    return IntentStore(tmp_path / "intent", clock=clock or Clock())


def _snapshots(store: IntentStore) -> list[dict[str, object]]:
    data = json.loads(store.path_for("claude-code", "s").read_text(encoding="ascii"))
    snapshots: list[dict[str, object]] = data["snapshots"]
    return snapshots


def _lock(store: IntentStore) -> Path:
    path = store.path_for("claude-code", "s")
    return path.with_name(path.name + ".lock")


def test_default_directory_is_under_the_user_state_dir() -> None:
    directory = store_module.default_intent_dir()
    assert directory.name == "intent"
    assert "mcp-security-proxy" in directory.parts


def test_file_name_is_a_digest_of_client_and_session(tmp_path: Path) -> None:
    store = _store(tmp_path)
    name = record_name("claude-code", "session-1")
    assert store.path_for("claude-code", "session-1").name == name
    assert "session-1" not in name
    assert name != record_name("claude-code", "session-2")
    assert name != record_name("other", "session-1")


def test_latest_prompt_uses_only_the_newest_snapshot(tmp_path: Path) -> None:
    clock = Clock()
    store = _store(tmp_path, clock)
    store.add_snapshot("claude-code", "s", [A])
    clock.now += 10
    store.add_snapshot("claude-code", "s", [B])
    assert store.load("claude-code", "s", 60) == frozenset({B})
    assert store.load("claude-code", "s", 60, "latest_prompt") == frozenset({B})


def test_session_scope_uses_the_union_of_unexpired_snapshots(tmp_path: Path) -> None:
    clock = Clock()
    store = _store(tmp_path, clock)
    store.add_snapshot("claude-code", "s", [A])
    clock.now += 10
    store.add_snapshot("claude-code", "s", [B])
    assert store.load("claude-code", "s", 60, "session") == frozenset({A, B})


def test_empty_prompt_replaces_older_mentions_under_latest_prompt(tmp_path: Path) -> None:
    clock = Clock()
    store = _store(tmp_path, clock)
    store.add_snapshot("claude-code", "s", [A])
    clock.now += 1
    store.add_snapshot("claude-code", "s", [])
    assert store.load("claude-code", "s", 60, "latest_prompt") == frozenset()
    assert store.load("claude-code", "s", 60, "session") == frozenset({A})


def test_new_prompts_never_refresh_old_destinations(tmp_path: Path) -> None:
    clock = Clock()
    store = _store(tmp_path, clock)
    store.add_snapshot("claude-code", "s", [A])
    clock.now += 50
    store.add_snapshot("claude-code", "s", [B])
    clock.now += 20
    store.add_snapshot("claude-code", "s", [])  # an unrelated prompt
    clock.now += 15
    # A was named 85 s ago and has expired; B (35 s) has not.
    assert store.load("claude-code", "s", 60, "session") == frozenset({B})
    clock.now += 30
    assert store.load("claude-code", "s", 60, "session") == frozenset()


def test_file_holds_only_digests_and_timestamps(tmp_path: Path) -> None:
    store = _store(tmp_path)
    store.add_snapshot("claude-code", "s", [A, B])
    data = json.loads(store.path_for("claude-code", "s").read_text(encoding="ascii"))
    assert data == {"version": 3, "snapshots": [{"t": 1_000_000.0, "d": sorted([A, B])}]}


def test_two_sessions_are_isolated(tmp_path: Path) -> None:
    store = _store(tmp_path)
    store.add_snapshot("claude-code", "one", [A])
    store.add_snapshot("claude-code", "two", [B])
    assert store.load("claude-code", "one", 60, "session") == frozenset({A})
    assert store.load("claude-code", "two", 60, "session") == frozenset({B})
    assert store.load("claude-code", "three", 60, "session") is None


def test_expired_record_is_ignored_and_removed(tmp_path: Path) -> None:
    clock = Clock()
    store = _store(tmp_path, clock)
    store.add_snapshot("claude-code", "s", [A])
    clock.now += 61
    assert store.load("claude-code", "s", 60, "session") is None
    assert not store.path_for("claude-code", "s").exists()


def test_future_dated_record_is_absent(tmp_path: Path) -> None:
    clock = Clock()
    store = _store(tmp_path, clock)
    store.add_snapshot("claude-code", "s", [A])
    clock.now -= 3600
    assert store.load("claude-code", "s", MAX_TTL_S) is None


def test_writer_keeps_at_most_seven_days(tmp_path: Path) -> None:
    clock = Clock()
    store = _store(tmp_path, clock)
    store.add_snapshot("claude-code", "s", [A])
    clock.now += MAX_TTL_S + 1
    store.add_snapshot("claude-code", "s", [B])
    assert [item["d"] for item in _snapshots(store)] == [[B]]


def test_snapshot_count_is_bounded_oldest_first(tmp_path: Path) -> None:
    clock = Clock()
    store = _store(tmp_path, clock)
    digests = [destination_digest("host", f"h{i}.example") for i in range(MAX_SNAPSHOTS + 5)]
    for digest in digests:
        store.add_snapshot("claude-code", "s", [digest])
        clock.now += 1
    snapshots = _snapshots(store)
    assert len(snapshots) == MAX_SNAPSHOTS
    assert [item["d"] for item in snapshots] == [[digest] for digest in digests[5:]]


def test_digest_count_is_bounded_by_evicting_whole_snapshots(tmp_path: Path) -> None:
    clock = Clock()
    store = _store(tmp_path, clock)
    store.add_snapshot("claude-code", "s", [A])
    clock.now += 1
    store.add_snapshot("claude-code", "s", [B, C])
    clock.now += 1
    many = [destination_digest("host", f"h{i}.example") for i in range(MAX_DIGESTS - 2)]
    store.add_snapshot("claude-code", "s", many)
    assert store.load("claude-code", "s", 60, "session") == frozenset({B, C, *many})


def test_snapshot_too_large_to_store_removes_the_record(tmp_path: Path) -> None:
    clock = Clock()
    store = _store(tmp_path, clock)
    store.add_snapshot("claude-code", "s", [A])
    clock.now += 1
    too_many = [destination_digest("host", f"h{i}.example") for i in range(MAX_DIGESTS + 1)]
    store.add_snapshot("claude-code", "s", too_many)
    assert not store.path_for("claude-code", "s").exists()
    assert store.load("claude-code", "s", 60) is None


def test_invalidate_removes_the_record(tmp_path: Path) -> None:
    store = _store(tmp_path)
    store.add_snapshot("claude-code", "s", [A])
    store.invalidate("claude-code", "s")
    assert store.load("claude-code", "s", 60) is None


def test_add_rejects_non_digests(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="digest"):
        _store(tmp_path).add_snapshot("claude-code", "s", ["bob@example.com"])


@pytest.mark.parametrize("batch", range(20))
def test_concurrent_writers_keep_whole_snapshots(tmp_path: Path, batch: int) -> None:
    store = IntentStore(tmp_path / "intent")  # the real clock keeps snapshots ordered
    snapshots = [
        frozenset(destination_digest("host", f"b{batch}-t{i}-{j}.example") for j in range(2))
        for i in range(8)
    ]
    ready = threading.Barrier(len(snapshots), timeout=10)

    def write(digests: frozenset[str]) -> None:
        ready.wait()
        store.add_snapshot("claude-code", "s", digests)

    with ThreadPoolExecutor(max_workers=len(snapshots)) as pool:
        futures = [pool.submit(write, digests) for digests in snapshots]
    # Futures retain every writer exception; failures cannot become unhandled-thread warnings.
    failures = [failure for future in futures if (failure := future.exception()) is not None]
    if failures:
        raise BaseExceptionGroup("intent writer failures", failures)
    assert store.load("claude-code", "s", 600, "session") == frozenset().union(*snapshots)
    assert sorted(item["d"] for item in _snapshots(store)) == sorted(
        sorted(digests) for digests in snapshots
    )
    assert not _lock(store).exists()


def test_stale_lock_is_broken(tmp_path: Path) -> None:
    store = _store(tmp_path)
    store.add_snapshot("claude-code", "s", [A])
    lock = _lock(store)
    lock.write_bytes(b"")
    old = lock.stat().st_mtime - store_module.LOCK_STALE_S - 5
    os.utime(lock, (old, old))
    store.add_snapshot("claude-code", "s", [B])
    assert store.load("claude-code", "s", 60) == frozenset({B})


def test_held_lock_times_out(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(store_module, "LOCK_TIMEOUT_S", 0.05)
    store = _store(tmp_path)
    store.add_snapshot("claude-code", "s", [A])
    _lock(store).write_bytes(b"")
    with pytest.raises(TimeoutError):
        store.add_snapshot("claude-code", "s", [B])
    assert store.load("claude-code", "s", 60) == frozenset({A})


def test_windows_transient_acquisition_denial_retries_exclusive_create(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = _store(tmp_path)
    store.add_snapshot("claude-code", "s", [A])
    real_open = os.open
    attempts = 0

    def transient_open(path: Path, flags: int, mode: int = 0o777) -> int:
        nonlocal attempts
        if path == _lock(store):
            attempts += 1
            assert flags == os.O_CREAT | os.O_EXCL | os.O_WRONLY
            assert mode == 0o600
            if attempts <= 2:
                # CPython's CRT open reports errno EACCES without a winerror value.
                raise PermissionError(errno.EACCES, "Permission denied")
        return real_open(path, flags, mode)

    monkeypatch.setattr(store_module, "sys", SimpleNamespace(platform="win32"))
    monkeypatch.setattr(store_module.os, "open", transient_open)
    store.add_snapshot("claude-code", "s", [B, C])
    assert attempts == 3
    assert [item["d"] for item in _snapshots(store)] == [[A], sorted([B, C])]
    assert not _lock(store).exists()


@pytest.mark.parametrize(
    ("platform", "error_number", "expected_sleeps"),
    [("win32", errno.EACCES, 3), ("linux", errno.EACCES, 0), ("win32", errno.EPERM, 0)],
)
def test_acquisition_permission_denial_fails_closed_with_bounded_wait(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    platform: str,
    error_number: int,
    expected_sleeps: int,
) -> None:
    store = _store(tmp_path)
    store.add_snapshot("claude-code", "s", [A])
    path = store.path_for("claude-code", "s")
    original = path.read_bytes()
    lock = _lock(store)
    lock.write_bytes(b"held")
    old = lock.stat().st_mtime - store_module.LOCK_STALE_S - 5
    os.utime(lock, (old, old))
    real_open = os.open
    denial = PermissionError(error_number, "Permission denied")
    timer = Clock(0)
    sleeps: list[float] = []
    attempts = 0

    def denied_open(target: Path, flags: int, mode: int = 0o777) -> int:
        nonlocal attempts
        if target == lock:
            attempts += 1
            raise denial
        return real_open(target, flags, mode)

    def sleep(delay: float) -> None:
        sleeps.append(delay)
        timer.now += delay

    monkeypatch.setattr(store_module, "sys", SimpleNamespace(platform=platform))
    monkeypatch.setattr(store_module.os, "open", denied_open)
    monkeypatch.setattr(store_module.time, "monotonic", timer)
    monkeypatch.setattr(store_module.time, "sleep", sleep)
    monkeypatch.setattr(store_module, "LOCK_TIMEOUT_S", 0.025)
    # Test acquisition directly so simulating POSIX does not require POSIX file metadata.
    with pytest.raises(PermissionError) as caught, store._locked(path):
        pytest.fail("permission denial must never enter the critical section")
    assert caught.value is denial
    assert len(sleeps) == expected_sleeps
    assert attempts == expected_sleeps + 1
    assert timer.now <= 0.025 + store_module._LOCK_POLL_S
    assert path.read_bytes() == original
    assert lock.read_bytes() == b"held"  # a permission failure is no basis for stale deletion


def test_windows_permission_and_existing_lock_share_one_deadline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = _store(tmp_path)
    store.add_snapshot("claude-code", "s", [A])
    real_open = os.open
    timer = Clock(0)
    attempts = 0

    def contended_open(path: Path, flags: int, mode: int = 0o777) -> int:
        nonlocal attempts
        if path == _lock(store):
            attempts += 1
            if attempts % 2:
                raise FileExistsError(errno.EEXIST, "File exists")
            raise PermissionError(errno.EACCES, "Permission denied")
        return real_open(path, flags, mode)

    def sleep(delay: float) -> None:
        timer.now += delay

    monkeypatch.setattr(store_module, "sys", SimpleNamespace(platform="win32"))
    monkeypatch.setattr(store_module.os, "open", contended_open)
    monkeypatch.setattr(store_module.time, "monotonic", timer)
    monkeypatch.setattr(store_module.time, "sleep", sleep)
    monkeypatch.setattr(store_module, "LOCK_TIMEOUT_S", 0.025)
    with pytest.raises(PermissionError):
        store.add_snapshot("claude-code", "s", [B])
    assert attempts == 4
    assert store.load("claude-code", "s", 60) == frozenset({A})


def test_unwritable_lock_directory_fails_within_deadline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = _store(tmp_path)
    store.add_snapshot("claude-code", "s", [A])
    path = store.path_for("claude-code", "s")
    original = path.read_bytes()
    lock = _lock(store)
    lock.mkdir()  # native Windows CRT open returns EACCES for this path, without mocking
    timer = Clock(0)
    sleeps: list[float] = []

    def sleep(delay: float) -> None:
        sleeps.append(delay)
        timer.now += delay

    monkeypatch.setattr(store_module.time, "monotonic", timer)
    monkeypatch.setattr(store_module.time, "sleep", sleep)
    monkeypatch.setattr(store_module, "LOCK_TIMEOUT_S", 0.025)
    # POSIX reports EEXIST instead; both paths must fail without publishing or deleting it.
    expected = PermissionError if sys.platform == "win32" else TimeoutError
    with pytest.raises(expected) as caught:
        store.add_snapshot("claude-code", "s", [B])
    if sys.platform == "win32":
        assert caught.value.errno == errno.EACCES
    assert len(sleeps) == 3
    assert timer.now <= 0.025 + store_module._LOCK_POLL_S
    assert path.read_bytes() == original
    assert lock.is_dir()
    assert sorted(store.directory.iterdir()) == sorted([path, lock])


def test_windows_publication_permission_denial_is_not_retried(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = _store(tmp_path)
    store.add_snapshot("claude-code", "s", [A])
    attempts = 0

    def denied_replace(source: str, target: Path) -> None:
        nonlocal attempts
        attempts += 1
        raise PermissionError(errno.EACCES, "Permission denied")

    monkeypatch.setattr(store_module, "sys", SimpleNamespace(platform="win32"))
    monkeypatch.setattr(store_module.os, "replace", denied_replace)
    with pytest.raises(PermissionError):
        store.add_snapshot("claude-code", "s", [B])
    assert attempts == 1
    assert store.load("claude-code", "s", 60) == frozenset({A})
    assert list(store.directory.iterdir()) == [store.path_for("claude-code", "s")]


def _record(*snapshots: object) -> bytes:
    return json.dumps({"version": 3, "snapshots": list(snapshots)}).encode()


@pytest.mark.parametrize(
    "content",
    [
        b"",
        b"not json",
        b"\xff\xfe",
        b"[]",
        json.dumps({"version": 1, "updated": 1_000_000, "entries": {}}).encode(),
        _record(),
        _record({"t": True, "d": []}),
        _record({"t": 1_000_000, "d": ["x"]}),
        _record({"t": 1_000_000, "d": {}}),
        _record({"t": 1_000_000, "d": [], "text": "x"}),
        _record({"t": 1_000_000, "d": []}, {"t": 999_000, "d": []}),
        _record({"t": 10**400, "d": []}),
        _record(*({"t": 1_000_000, "d": []} for _ in range(MAX_SNAPSHOTS + 1))),
        b"[" * 100_000,
    ],
)
def test_malformed_record_is_absent(tmp_path: Path, content: bytes) -> None:
    store = _store(tmp_path)
    store.add_snapshot("claude-code", "s", [A])
    store.path_for("claude-code", "s").write_bytes(content)
    assert store.load("claude-code", "s", 60) is None


def test_oversized_record_is_absent(tmp_path: Path) -> None:
    store = _store(tmp_path)
    store.add_snapshot("claude-code", "s", [A])
    store.path_for("claude-code", "s").write_bytes(b" " * (store_module.MAX_RECORD_BYTES + 1))
    assert store.load("claude-code", "s", 60) is None


def test_record_that_is_a_directory_is_absent(tmp_path: Path) -> None:
    store = _store(tmp_path)
    store.add_snapshot("claude-code", "other", [])
    store.path_for("claude-code", "s").mkdir()
    assert store.load("claude-code", "s", 60) is None


def test_missing_directory_is_absent(tmp_path: Path) -> None:
    assert _store(tmp_path).load("claude-code", "s", 60) is None


def test_purge_removes_only_stale_store_files(tmp_path: Path) -> None:
    clock = Clock(now=10_000_000.0)
    store = _store(tmp_path, clock)
    store.add_snapshot("claude-code", "fresh", [A])
    stale = store.path_for("claude-code", "stale")
    stale.write_bytes(b"{}")
    stale_lock = stale.with_name(stale.name + ".lock")
    stale_lock.write_bytes(b"")
    leftover = store.directory / ".tmp-abc.json"
    leftover.write_bytes(b"{}")
    unrelated = store.directory / "notes.txt"
    unrelated.write_bytes(b"keep")
    old = clock.now - MAX_TTL_S - 10
    for path in (stale, stale_lock, leftover, unrelated):
        os.chmod(path, 0o600)  # private, as the store writes them (POSIX ignores others)
        os.utime(path, (old, old))
    os.utime(store.path_for("claude-code", "fresh"), (clock.now, clock.now))
    store.purge()
    assert store.path_for("claude-code", "fresh").exists()
    assert unrelated.exists()
    assert not stale.exists()
    assert not stale_lock.exists()
    assert not leftover.exists()


def test_expired_reader_does_not_remove_concurrent_fresh_snapshot(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    clock = Clock()
    store = _store(tmp_path, clock)
    store.add_snapshot("claude-code", "s", [A])
    clock.now += 61
    real_locked = store._locked
    installed = False

    class ReplaceBeforeLock:
        def __enter__(self) -> None:
            nonlocal installed
            if not installed:
                installed = True
                monkeypatch.setattr(store, "_locked", real_locked)
                store.add_snapshot("claude-code", "s", [B])
            self.context = real_locked(store.path_for("claude-code", "s"))
            self.context.__enter__()
            return None

        def __exit__(self, *args: object) -> object:
            return self.context.__exit__(*args)

    monkeypatch.setattr(store, "_locked", lambda path: ReplaceBeforeLock())
    assert store.load("claude-code", "s", 60) is None
    assert store.path_for("claude-code", "s").exists()
    monkeypatch.setattr(store, "_locked", real_locked)
    assert store.load("claude-code", "s", 60) == frozenset({B})


def test_purge_rechecks_record_after_writer_replaces_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    clock = Clock(now=10_000_000.0)
    store = _store(tmp_path, clock)
    store._ensure_directory()
    stale = store.path_for("claude-code", "s")
    stale.write_bytes(b"{}")
    old = clock.now - MAX_TTL_S - 10
    os.chmod(stale, 0o600)
    os.utime(stale, (old, old))
    real_locked = store._locked
    installed = False

    class ReplaceBeforeLock:
        def __enter__(self) -> None:
            nonlocal installed
            if not installed:
                installed = True
                monkeypatch.setattr(store, "_locked", real_locked)
                store.add_snapshot("claude-code", "s", [B])
            self.context = real_locked(stale)
            self.context.__enter__()
            return None

        def __exit__(self, *args: object) -> object:
            return self.context.__exit__(*args)

    monkeypatch.setattr(store, "_locked", lambda path: ReplaceBeforeLock())
    store.purge()
    assert stale.exists()
    monkeypatch.setattr(store, "_locked", real_locked)
    assert store.load("claude-code", "s", 60) == frozenset({B})


def test_private_predicate_on_posix_semantics(monkeypatch: pytest.MonkeyPatch) -> None:
    # Exercised on every OS by simulating POSIX; the real-file checks below run on POSIX only.
    monkeypatch.setattr(store_module.sys, "platform", "linux")
    monkeypatch.setattr(store_module.os, "geteuid", lambda: 1000, raising=False)

    def fake(mode: int, uid: int) -> os.stat_result:
        return os.stat_result((mode, 0, 0, 1, uid, 0, 0, 0, 0, 0))

    assert store_module._private(fake(stat.S_IFREG | 0o600, 1000))
    assert not store_module._private(fake(stat.S_IFREG | 0o640, 1000))
    assert not store_module._private(fake(stat.S_IFREG | 0o604, 1000))
    assert not store_module._private(fake(stat.S_IFREG | 0o600, 0))


@POSIX_ONLY
def test_posix_modes(tmp_path: Path) -> None:
    store = _store(tmp_path)
    store.add_snapshot("claude-code", "s", [A])
    assert stat.S_IMODE(os.stat(store.directory).st_mode) == 0o700
    assert stat.S_IMODE(os.stat(store.path_for("claude-code", "s")).st_mode) == 0o600


@POSIX_ONLY
def test_posix_tightens_an_existing_directory(tmp_path: Path) -> None:
    store = _store(tmp_path)
    store.directory.mkdir()
    os.chmod(store.directory, 0o755)  # noqa: S103 - the case under test
    store.add_snapshot("claude-code", "s", [A])
    assert stat.S_IMODE(os.stat(store.directory).st_mode) == 0o700


@POSIX_ONLY
@pytest.mark.parametrize("mode", [0o640, 0o604, 0o644, 0o666])
def test_posix_record_readable_by_others_is_ignored(tmp_path: Path, mode: int) -> None:
    store = _store(tmp_path)
    store.add_snapshot("claude-code", "s", [A])
    os.chmod(store.path_for("claude-code", "s"), mode)
    assert store.load("claude-code", "s", 60) is None


@POSIX_ONLY
def test_posix_open_directory_is_ignored(tmp_path: Path) -> None:
    store = _store(tmp_path)
    store.add_snapshot("claude-code", "s", [A])
    os.chmod(store.directory, 0o755)  # noqa: S103 - the case under test
    assert store.load("claude-code", "s", 60) is None


@POSIX_ONLY
def test_posix_record_owned_by_another_user_is_ignored(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = _store(tmp_path)
    store.add_snapshot("claude-code", "s", [A])
    real = os.geteuid()
    monkeypatch.setattr(store_module.os, "geteuid", lambda: real + 1)
    assert store.load("claude-code", "s", 60) is None


@POSIX_ONLY
def test_posix_symlinked_record_is_ignored(tmp_path: Path) -> None:
    store = _store(tmp_path)
    store.add_snapshot("claude-code", "real", [A])
    store.path_for("claude-code", "s").symlink_to(store.path_for("claude-code", "real"))
    assert store.load("claude-code", "s", 60) is None


@POSIX_ONLY
def test_posix_fifo_record_does_not_block(tmp_path: Path) -> None:
    store = _store(tmp_path)
    store.add_snapshot("claude-code", "other", [])
    os.mkfifo(store.path_for("claude-code", "s"), 0o600)
    assert store.load("claude-code", "s", 60) is None


def _legacy(store: IntentStore, *digests: str) -> None:
    payload = {"version": 2, "snapshots": [{"t": 1_000_000.0, "d": sorted(digests)}]}
    store.path_for("claude-code", "s").write_text(json.dumps(payload), encoding="ascii")


def test_older_record_serves_load_but_gives_no_scope(tmp_path: Path) -> None:
    store = _store(tmp_path)
    store.add_snapshot("claude-code", "s", [A])
    _legacy(store, A)
    assert store.load("claude-code", "s", 60) == frozenset({A})
    assert store.load_scope("claude-code", "s", 60) is None


def test_current_record_gives_scope(tmp_path: Path) -> None:
    store = _store(tmp_path)
    store.add_snapshot("claude-code", "s", [A])
    assert store.load_scope("claude-code", "s", 60) == frozenset({A})


def test_new_snapshot_replaces_an_older_record_without_its_snapshots(tmp_path: Path) -> None:
    store = _store(tmp_path)
    store.add_snapshot("claude-code", "s", [A])
    _legacy(store, A)
    store.add_snapshot("claude-code", "s", [B])
    assert store.load_scope("claude-code", "s", 60, "session") == frozenset({B})
