"""``LocalFlowState`` and the shared session taint marker (ADR-0024 sections 1 and 5)."""

from __future__ import annotations

import os
import re
import subprocess
import sys
import textwrap
import threading
import time
from datetime import timedelta
from pathlib import Path

import pytest

from mcp_security_proxy.core import DecisionContext, FlowState, FlowTaint
from mcp_security_proxy.intent import flow as flow_module
from mcp_security_proxy.intent.flow import (
    MARKER_SUFFIX,
    MAX_SOURCES,
    LocalFlowState,
    create_marker,
    marker_name,
    marker_state,
    purge_markers,
)
from mcp_security_proxy.intent.store import MAX_TTL_S, IntentStore, record_name

CLIENT = "claude-code"
SESSION = "sess-secret-id-1"
CTX = DecisionContext(session_id="proxy-session")
NOW = time.time()


@pytest.fixture
def directory(tmp_path: Path) -> Path:
    return tmp_path / "intent"


def _state(directory: Path, session: str | None = SESSION, **kwargs: object) -> LocalFlowState:
    return LocalFlowState(session, directory=directory, clock=lambda: NOW, **kwargs)  # type: ignore[arg-type]


def _files(directory: Path) -> list[Path]:
    return sorted(directory.iterdir()) if directory.exists() else []


def test_satisfies_the_flow_state_contract(directory: Path) -> None:
    state: FlowState = _state(directory)
    assert state.assess(CTX).state is FlowTaint.CLEAN


def test_marker_name_is_a_digest_with_its_own_suffix() -> None:
    name = marker_name(CLIENT, SESSION)
    assert re.fullmatch(r"[0-9a-f]{64}\.taint", name)
    assert name != record_name(CLIENT, SESSION)
    assert name.removesuffix(MARKER_SUFFIX) == record_name(CLIENT, SESSION).removesuffix(".json")
    assert SESSION not in name


def test_missing_marker_and_directory_are_clean(directory: Path) -> None:
    assert not directory.exists()
    assert _state(directory).assess(CTX).state is FlowTaint.CLEAN
    assert marker_state(directory, CLIENT, SESSION) is FlowTaint.CLEAN
    directory.mkdir()
    assert _state(directory).assess(CTX).state is FlowTaint.CLEAN


def test_without_a_session_link_only_this_proxy_is_tracked(directory: Path) -> None:
    state = _state(directory, None)
    assert state.assess(CTX).state is FlowTaint.CLEAN
    state.mark("srv", "fetch", CTX)
    assert state.assess(CTX).state is FlowTaint.LOCAL
    assert not directory.exists()
    for bad in ("", "x" * 257, "bad\x00id"):
        other = _state(directory, bad)
        other.mark("srv", "fetch", CTX)
        assert other.assess(CTX).state is FlowTaint.LOCAL
    assert not directory.exists()


def test_mark_creates_one_empty_marker_and_assess_is_local(directory: Path) -> None:
    state = _state(directory)
    state.mark("web", "fetch", CTX)
    files = _files(directory)
    assert [path.name for path in files] == [marker_name(CLIENT, SESSION)]
    assert files[0].stat().st_size == 0
    assessment = state.assess(CTX)
    assert assessment.state is FlowTaint.LOCAL
    assert [(s.server_id, s.tool_name) for s in assessment.sources] == [("web", "fetch")]


def test_another_proxy_of_the_session_sees_session(directory: Path) -> None:
    _state(directory).mark("web", "fetch", CTX)
    other = _state(directory).assess(CTX)
    assert other.state is FlowTaint.SESSION
    assert other.sources == ()


def test_sessions_and_clients_are_isolated(directory: Path) -> None:
    _state(directory).mark("web", "fetch", CTX)
    assert _state(directory, "sess-other").assess(CTX).state is FlowTaint.CLEAN
    assert _state(directory, client="other-client").assess(CTX).state is FlowTaint.CLEAN
    assert marker_state(directory, CLIENT, SESSION) is FlowTaint.SESSION


def test_sources_are_the_newest_eight_without_content(directory: Path) -> None:
    clock = iter(range(1000, 2000))
    state = LocalFlowState(None, directory=directory, clock=lambda: float(next(clock)))
    for index in range(MAX_SOURCES + 3):
        state.mark(f"srv{index}", f"tool{index}", CTX)
    sources = state.assess(CTX).sources
    assert len(sources) == MAX_SOURCES
    assert [s.server_id for s in sources] == [f"srv{i}" for i in range(MAX_SOURCES + 2, 2, -1)]
    assert sources[0].seen_at - sources[1].seen_at == timedelta(seconds=1)
    assert set(type(sources[0]).model_fields) == {"server_id", "tool_name", "seen_at"}


def test_mark_never_raises_and_still_taints(
    directory: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state = _state(directory)
    state.mark("", "", CTX)  # an invalid source record must not lose the taint
    assert state.assess(CTX).state is FlowTaint.LOCAL
    assert state.assess(CTX).sources == ()

    def boom(*_args: object, **_kwargs: object) -> None:
        raise PermissionError("denied")

    monkeypatch.setattr(flow_module, "create_marker", boom)
    other = _state(directory, "sess-2")
    other.mark("web", "fetch", CTX)
    assert other.assess(CTX).state is FlowTaint.LOCAL


def test_marker_is_created_exclusively_and_never_rewritten(directory: Path) -> None:
    create_marker(directory, CLIENT, SESSION, clock=lambda: NOW)
    path = directory / marker_name(CLIENT, SESSION)
    os.utime(path, (NOW - 100, NOW - 100))
    before = path.stat()
    with pytest.raises(FileExistsError):
        os.close(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0)))
    create_marker(directory, CLIENT, SESSION, clock=lambda: NOW)
    _state(directory).mark("web", "fetch", CTX)
    after = path.stat()
    assert (after.st_mtime, after.st_size) == (before.st_mtime, 0)
    assert _files(directory) == [path]


def test_a_marker_that_cannot_be_checked_is_unknown(
    directory: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    create_marker(directory, CLIENT, SESSION)
    path = directory / marker_name(CLIENT, SESSION)
    real_lstat = os.lstat

    def lstat(target: object, *args: object, **kwargs: object) -> os.stat_result:
        if str(target) == str(path):
            raise PermissionError("denied")
        return real_lstat(target, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(os, "lstat", lstat)
    assert marker_state(directory, CLIENT, SESSION) is FlowTaint.UNKNOWN
    assessment = _state(directory).assess(CTX)
    assert assessment.state is FlowTaint.UNKNOWN
    assert assessment.sources == ()


def test_a_marker_that_is_not_a_regular_file_is_unknown(directory: Path) -> None:
    directory.mkdir()
    (directory / marker_name(CLIENT, SESSION)).mkdir()
    assert _state(directory).assess(CTX).state is FlowTaint.UNKNOWN


def test_a_local_taint_outranks_an_unreadable_marker(directory: Path) -> None:
    directory.mkdir()
    (directory / marker_name(CLIENT, SESSION)).mkdir()
    state = _state(directory)
    state.mark("web", "fetch", CTX)
    assert state.assess(CTX).state is FlowTaint.LOCAL


def test_a_directory_in_place_of_the_state_directory_is_unknown(tmp_path: Path) -> None:
    blocker = tmp_path / "intent"
    blocker.write_bytes(b"")
    assert _state(blocker).assess(CTX).state is FlowTaint.UNKNOWN
    _state(blocker).mark("web", "fetch", CTX)  # cannot create; still no raise


def test_expired_marker_reads_clean_and_is_replaced_by_the_next_mark(directory: Path) -> None:
    create_marker(directory, CLIENT, SESSION)
    path = directory / marker_name(CLIENT, SESSION)
    born = path.stat().st_mtime  # the file system's clock, not the test's
    fresh = born + MAX_TTL_S - 10
    assert marker_state(directory, CLIENT, SESSION, clock=lambda: fresh) is FlowTaint.SESSION
    stale = born + MAX_TTL_S + 10
    assert marker_state(directory, CLIENT, SESSION, clock=lambda: stale) is FlowTaint.CLEAN
    # A mark after expiry replaces the marker; the old file is not rewritten in place.
    create_marker(directory, CLIENT, SESSION, clock=lambda: stale)
    assert marker_state(directory, CLIENT, SESSION) is FlowTaint.SESSION  # the new file is fresh
    assert path.stat().st_mtime >= born


def test_purge_markers_removes_only_expired_markers(directory: Path) -> None:
    create_marker(directory, CLIENT, "old")
    create_marker(directory, CLIENT, "new")
    old = directory / marker_name(CLIENT, "old")
    stale = old.stat().st_mtime - MAX_TTL_S - 100
    os.utime(old, (stale, stale))
    store = IntentStore(directory)
    store.add_snapshot(CLIENT, "old", [])
    record = store.path_for(CLIENT, "old")
    os.utime(record, (stale, stale))
    store.purge()  # the intent store's purge leaves markers alone
    assert old.exists()
    purge_markers(directory)
    assert not old.exists()
    assert (directory / marker_name(CLIENT, "new")).exists()
    purge_markers(directory / "missing")  # never raises


def test_nothing_but_an_empty_digest_named_file_reaches_the_disk(directory: Path) -> None:
    state = _state(directory)
    state.mark("secret-server-name", "secret-tool-name", CTX)
    (path,) = _files(directory)
    assert path.read_bytes() == b""
    for secret in (SESSION, "secret-server-name", "secret-tool-name", CLIENT):
        assert secret not in path.name


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX modes")
def test_posix_marker_and_directory_are_private(directory: Path) -> None:
    create_marker(directory, CLIENT, SESSION)
    assert (directory.stat().st_mode & 0o777) == 0o700
    assert ((directory / marker_name(CLIENT, SESSION)).stat().st_mode & 0o777) == 0o600
    path = directory / marker_name(CLIENT, SESSION)
    path.chmod(0o644)
    assert marker_state(directory, CLIENT, SESSION) is FlowTaint.UNKNOWN


def test_concurrent_marks_from_threads_leave_one_marker(directory: Path) -> None:
    barrier = threading.Barrier(16)
    errors: list[BaseException] = []

    def worker() -> None:
        try:
            barrier.wait()
            create_marker(directory, CLIENT, SESSION)
            _state(directory).mark("web", "fetch", CTX)
        except BaseException as exc:
            errors.append(exc)

    threads = [threading.Thread(target=worker) for _ in range(16)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert errors == []
    assert [p.name for p in _files(directory)] == [marker_name(CLIENT, SESSION)]
    assert marker_state(directory, CLIENT, SESSION) is FlowTaint.SESSION


def test_concurrent_marks_from_processes_leave_one_marker(directory: Path) -> None:
    code = textwrap.dedent(
        """
        import sys, time
        from pathlib import Path
        from mcp_security_proxy.intent.flow import create_marker
        directory, go = Path(sys.argv[1]), Path(sys.argv[2])
        while not go.exists():
            time.sleep(0.001)
        for _ in range(20):
            create_marker(directory, "claude-code", sys.argv[3])
        """
    )
    go = directory.parent / "go"
    src = str(Path(flow_module.__file__).resolve().parents[2])
    env = {**os.environ, "PYTHONPATH": os.pathsep.join([src, os.environ.get("PYTHONPATH", "")])}
    procs = [
        subprocess.Popen([sys.executable, "-c", code, str(directory), str(go), SESSION], env=env)  # noqa: S603
        for _ in range(2)
    ]
    go.write_bytes(b"")
    assert [proc.wait(timeout=60) for proc in procs] == [0, 0]
    assert [p.name for p in _files(directory)] == [marker_name(CLIENT, SESSION)]
