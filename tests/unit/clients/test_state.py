"""The protected-state file (ADR-0016 decision 8)."""

from __future__ import annotations

import json
import os
import stat
import sys
from datetime import UTC, datetime
from pathlib import Path

import pytest

from mcp_security_proxy.clients import privatefs
from mcp_security_proxy.clients.model import ClientId, ProtectedRecord, ProtectedState, Scope
from mcp_security_proxy.clients.privatefs import atomic_write_private, ensure_private_dir
from mcp_security_proxy.clients.state import (
    STATE_NAME,
    StateError,
    add_record,
    find_record,
    load_state,
    records_for_path,
    records_for_server,
    remove_record,
    save_state,
    state_path,
)

POSIX_ONLY = pytest.mark.skipif(sys.platform == "win32", reason="POSIX permissions")
NOW = datetime(2026, 11, 29, 10, 15, 0, tzinfo=UTC)
CONFIG = Path(__file__).resolve().parent / "virtual" / "config.json"
OTHER = CONFIG.with_name("other.json")


def _record(name: str, path: Path = CONFIG, server_id: str | None = None) -> ProtectedRecord:
    return ProtectedRecord(
        server_id=server_id or name,
        client=ClientId.CLAUDE_CODE,
        scope=Scope.PROJECT,
        path=path,
        locator=("mcpServers", name),
        name=name,
        # Key order is kept on save and load: unwrap restores the entry exactly.
        original_entry={"env": {"TOKEN": "s3cret"}, "command": "npx", "args": ["-y", name]},
        wrapped_digest="0" * 64,
        backup_id="20261129T101500Z-0000000000000000",
        created_at=NOW,
    )


GITHUB = _record("github")
FS = _record("fs")
GITHUB_OTHER = _record("github", path=OTHER)


def _state(*records: ProtectedRecord) -> ProtectedState:
    return ProtectedState(records=records)


def _write_raw(root: Path, payload: bytes) -> None:
    ensure_private_dir(root)
    atomic_write_private(state_path(root), payload)


def test_missing_file_is_empty_state(tmp_path: Path) -> None:
    assert load_state(tmp_path / "clients") == ProtectedState()


def test_save_and_load_round_trip(tmp_path: Path) -> None:
    root = tmp_path / "data" / "clients"
    state = _state(GITHUB, FS, GITHUB_OTHER)
    save_state(root, state)
    loaded = load_state(root)
    assert loaded == state
    assert list(loaded.records[0].original_entry) == ["env", "command", "args"]
    assert sorted(p.name for p in root.iterdir()) == [STATE_NAME]


def test_save_replaces_previous_state(tmp_path: Path) -> None:
    root = tmp_path / "clients"
    save_state(root, _state(GITHUB, FS))
    save_state(root, _state(FS))
    assert load_state(root) == _state(FS)


def test_failed_save_keeps_previous_state(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = tmp_path / "clients"
    save_state(root, _state(GITHUB))

    def broken_replace(src: object, dst: object) -> None:
        raise OSError("simulated failure")

    monkeypatch.setattr(privatefs.os, "replace", broken_replace)
    with pytest.raises(OSError, match="simulated"):
        save_state(root, _state(FS))
    monkeypatch.undo()
    assert load_state(root) == _state(GITHUB)
    assert sorted(p.name for p in root.iterdir()) == [STATE_NAME]


def test_save_refuses_duplicate_entries(tmp_path: Path) -> None:
    with pytest.raises(StateError, match="same entry"):
        save_state(tmp_path, _state(GITHUB, _record("github", server_id="github-2")))
    assert not state_path(tmp_path).exists()


@POSIX_ONLY
def test_state_is_user_only(tmp_path: Path) -> None:
    root = tmp_path / "clients"
    save_state(root, _state(GITHUB))
    assert stat.S_IMODE(os.lstat(root).st_mode) == 0o700
    assert stat.S_IMODE(os.lstat(state_path(root)).st_mode) == 0o600


@POSIX_ONLY
def test_loose_state_file_is_refused(tmp_path: Path) -> None:
    root = tmp_path / "clients"
    save_state(root, _state(GITHUB))
    state_path(root).chmod(0o666)
    with pytest.raises(StateError, match="not private"):
        load_state(root)


@pytest.mark.parametrize(
    ("payload", "message"),
    [
        (b"", "not valid JSON"),
        (b"{", "not valid JSON"),
        (b"\xff", "not valid JSON"),
        (b"[]", "not an object"),
        (b"{}", "unsupported version"),
        (b'{"version": 2, "records": []}', "unsupported version"),
        (b'{"version": "1", "records": []}', "unsupported version"),
        (b'{"version": 1, "records": [], "extra": 1}', "invalid"),
        (b'{"version": 1, "records": [{}]}', "invalid"),
        (b'{"version": 1, "version": 1, "records": []}', "not valid JSON"),
    ],
)
def test_corrupt_state_raises(tmp_path: Path, payload: bytes, message: str) -> None:
    root = tmp_path / "clients"
    _write_raw(root, payload)
    with pytest.raises(StateError, match=message):
        load_state(root)
    assert state_path(root).read_bytes() == payload  # never reset


def test_duplicate_entries_in_file_raise(tmp_path: Path) -> None:
    root = tmp_path / "clients"
    record = json.loads(GITHUB.model_dump_json())
    _write_raw(root, json.dumps({"version": 1, "records": [record, record]}).encode())
    with pytest.raises(StateError, match="same entry"):
        load_state(root)


def test_errors_never_echo_values(tmp_path: Path) -> None:
    root = tmp_path / "clients"
    record = json.loads(GITHUB.model_dump_json())
    record["wrapped_digest"] = "s3cret"
    _write_raw(root, json.dumps({"version": 1, "records": [record]}).encode())
    with pytest.raises(StateError) as info:
        load_state(root)
    assert "s3cret" not in str(info.value)
    assert "wrapped_digest" in str(info.value)
    assert info.value.__cause__ is None
    assert info.value.__suppress_context__


def test_find_by_path_and_locator() -> None:
    state = _state(GITHUB, FS, GITHUB_OTHER)
    assert find_record(state, CONFIG, ["mcpServers", "github"]) == GITHUB
    assert find_record(state, OTHER, ("mcpServers", "github")) == GITHUB_OTHER
    assert find_record(state, OTHER, ("mcpServers", "fs")) is None


def test_records_for_path_and_server() -> None:
    shared = _record("gh", path=OTHER, server_id="github")
    state = _state(GITHUB, FS, shared)
    assert records_for_path(state, CONFIG) == (GITHUB, FS)
    assert records_for_path(state, CONFIG.with_name("none.json")) == ()
    assert records_for_server(state, "github") == (GITHUB, shared)
    assert records_for_server(state, "missing") == ()


def test_add_record() -> None:
    state = add_record(add_record(ProtectedState(), GITHUB), GITHUB_OTHER)
    assert state.records == (GITHUB, GITHUB_OTHER)
    with pytest.raises(StateError, match="already recorded"):
        add_record(state, _record("github", server_id="github-2"))


def test_remove_record() -> None:
    state = _state(GITHUB, FS)
    assert remove_record(state, CONFIG, ("mcpServers", "github")) == _state(FS)
    assert state == _state(GITHUB, FS)  # unchanged
    with pytest.raises(KeyError):
        remove_record(state, OTHER, ("mcpServers", "github"))
