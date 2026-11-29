"""Backups, their verification and the restore planner (ADR-0016 decisions 8-9, plan §4.9)."""

from __future__ import annotations

import json
import os
import stat
import sys
from collections.abc import Callable
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path

import pytest
from pydantic import JsonValue, ValidationError

from mcp_security_proxy.clients import backup as backup_module
from mcp_security_proxy.clients.backup import (
    MANIFEST_NAME,
    BackupError,
    BackupSource,
    RestoreAction,
    backup_dir,
    create_backup,
    format_posix_mode,
    list_backups,
    load_backup,
    new_backup_id,
    plan_restore,
    plan_whole_file_restore,
)
from mcp_security_proxy.clients.model import (
    BACKUP_ID_PATTERN,
    BackupFile,
    ClientId,
    ProtectedRecord,
    Scope,
    entry_digest,
    sha256_hex,
)
from mcp_security_proxy.clients.privatefs import atomic_write_private

POSIX_ONLY = pytest.mark.skipif(sys.platform == "win32", reason="POSIX permissions")
NOW = datetime(2026, 11, 29, 10, 15, 0, tzinfo=UTC)
ORIGINAL = b'{"mcpServers": {"github": {"command": "npx", "env": {"TOKEN": "s3cret"}}}}\n'
WRAPPED = b'{"mcpServers": {"github": {"command": "mcp-security-proxy"}}}\n'


def _config(tmp_path: Path, name: str = "config.json") -> Path:
    # A stand-in configuration path; nothing is read from or written to it by the backup code.
    return (tmp_path / "project" / name).resolve()


def _source(path: Path, original: bytes = ORIGINAL, after: bytes = WRAPPED) -> BackupSource:
    return BackupSource(
        client=ClientId.CLAUDE_CODE,
        scope=Scope.PROJECT,
        path=path,
        original=original,
        sha256_after=sha256_hex(after),
        servers=("github",),
        posix_mode=0o100644,
    )


def _root(tmp_path: Path) -> Path:
    return tmp_path / "data" / "clients"


def _rewrite_manifest(root: Path, backup_id: str, edit: object) -> None:
    manifest = backup_dir(root, backup_id) / MANIFEST_NAME
    data = json.loads(manifest.read_bytes())
    edit(data)  # type: ignore[operator]
    manifest.write_bytes(json.dumps(data).encode())


# ---------------------------------------------------------------------- IDs


def test_new_backup_id_matches_pattern() -> None:
    first = new_backup_id(NOW)
    assert BACKUP_ID_PATTERN.fullmatch(first)
    assert first.startswith("20261129T101500Z-")
    assert new_backup_id(NOW) != first


def test_new_backup_id_converts_to_utc() -> None:
    local = NOW.astimezone(timezone(timedelta(hours=5)))
    assert new_backup_id(local).startswith("20261129T101500Z-")


def test_new_backup_id_rejects_naive_time() -> None:
    with pytest.raises(ValueError, match="timezone-aware"):
        new_backup_id(datetime(2026, 11, 29))


def test_new_backup_id_defaults_to_now() -> None:
    assert BACKUP_ID_PATTERN.fullmatch(new_backup_id())


@pytest.mark.parametrize("bad", ["", "..", "../x", "20261129T101500Z-xyz", "a/b"])
def test_backup_dir_rejects_malformed_id(tmp_path: Path, bad: str) -> None:
    with pytest.raises(BackupError):
        backup_dir(tmp_path, bad)


def test_format_posix_mode() -> None:
    assert format_posix_mode(0o100600) == "0o600"
    assert format_posix_mode(0o100644) == "0o644"
    assert format_posix_mode(0o104755) == "0o4755"
    assert format_posix_mode(0o100000) == "0o000"


# ---------------------------------------------------------------------- create and load


def test_create_and_load_round_trip(tmp_path: Path) -> None:
    root = _root(tmp_path)
    first, second = _config(tmp_path, "a.json"), _config(tmp_path, "b.json")
    manifest = create_backup(
        root,
        [_source(first), _source(second, original=b"", after=b"x")],
        tool_version="0.5.0",
        now=NOW,
    )
    assert manifest.version == 1
    assert manifest.created_at == NOW
    assert manifest.tool_version == "0.5.0"
    assert [f.stored_as for f in manifest.files] == ["0.bin", "1.bin"]
    item = manifest.files[0]
    assert item.size == len(ORIGINAL)
    assert item.sha256_before == sha256_hex(ORIGINAL)
    assert item.sha256_after == sha256_hex(WRAPPED)
    assert item.servers == ("github",)
    assert item.posix_mode == (None if sys.platform == "win32" else "0o644")

    directory = backup_dir(root, manifest.backup_id)
    assert sorted(p.name for p in directory.iterdir()) == ["0.bin", "1.bin", MANIFEST_NAME]
    assert (directory / "0.bin").read_bytes() == ORIGINAL

    loaded = load_backup(root, manifest.backup_id)
    assert loaded.manifest == manifest
    assert loaded.directory == directory
    assert loaded.originals == {first: ORIGINAL, second: b""}
    assert loaded.file(first) == item
    with pytest.raises(KeyError):
        loaded.file(_config(tmp_path, "other.json"))


def test_backup_repr_hides_contents(tmp_path: Path) -> None:
    root = _root(tmp_path)
    source = _source(_config(tmp_path))
    assert "s3cret" not in repr(source)
    manifest = create_backup(root, [source], tool_version="0.5.0", now=NOW)
    assert "s3cret" not in repr(load_backup(root, manifest.backup_id))


def test_create_rejects_empty_and_duplicates(tmp_path: Path) -> None:
    root = _root(tmp_path)
    with pytest.raises(ValueError, match="at least one"):
        create_backup(root, [], tool_version="0.5.0")
    path = _config(tmp_path)
    with pytest.raises(ValueError, match="twice"):
        create_backup(root, [_source(path), _source(path)], tool_version="0.5.0")


def test_failed_create_removes_partial_backup(tmp_path: Path) -> None:
    root = _root(tmp_path)
    bad = BackupSource(
        client=ClientId.CODEX,
        scope=Scope.USER,
        path=_config(tmp_path),
        original=ORIGINAL,
        sha256_after="not-a-digest",
    )
    with pytest.raises(ValidationError):
        create_backup(root, [bad], tool_version="0.5.0")
    assert list((root / "backups").iterdir()) == []


def test_failed_manifest_write_removes_partial_backup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _root(tmp_path)
    real = backup_module.atomic_write_private

    def failing(path: Path, data: bytes) -> None:
        if path.name == MANIFEST_NAME:
            raise OSError("simulated failure")
        real(path, data)

    monkeypatch.setattr(backup_module, "atomic_write_private", failing)
    with pytest.raises(OSError, match="simulated"):
        create_backup(root, [_source(_config(tmp_path))], tool_version="0.5.0")
    assert list((root / "backups").iterdir()) == []


def test_id_collision_retries(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = _root(tmp_path)
    taken = "20261129T101500Z-0000000000000000"
    (root / "backups" / taken).mkdir(parents=True)
    ids = iter([taken, "20261129T101500Z-1111111111111111"])
    monkeypatch.setattr(backup_module, "new_backup_id", lambda now=None: next(ids))
    manifest = create_backup(root, [_source(_config(tmp_path))], tool_version="0.5.0", now=NOW)
    assert manifest.backup_id == "20261129T101500Z-1111111111111111"


def test_id_exhaustion_raises(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = _root(tmp_path)
    taken = "20261129T101500Z-0000000000000000"
    (root / "backups" / taken).mkdir(parents=True)
    monkeypatch.setattr(backup_module, "new_backup_id", lambda now=None: taken)
    with pytest.raises(BackupError, match="allocate"):
        create_backup(root, [_source(_config(tmp_path))], tool_version="0.5.0")


@POSIX_ONLY
def test_backup_is_user_only(tmp_path: Path) -> None:
    root = _root(tmp_path)
    manifest = create_backup(root, [_source(_config(tmp_path))], tool_version="0.5.0")
    directory = backup_dir(root, manifest.backup_id)
    for path in (root, root / "backups", directory):
        assert stat.S_IMODE(os.lstat(path).st_mode) == 0o700
    for path in directory.iterdir():
        assert stat.S_IMODE(os.lstat(path).st_mode) == 0o600


@POSIX_ONLY
def test_load_refuses_loose_stored_file(tmp_path: Path) -> None:
    root = _root(tmp_path)
    manifest = create_backup(root, [_source(_config(tmp_path))], tool_version="0.5.0")
    (backup_dir(root, manifest.backup_id) / "0.bin").chmod(0o666)
    with pytest.raises(BackupError, match="not private"):
        load_backup(root, manifest.backup_id)


# ---------------------------------------------------------------------- tampering


@pytest.fixture
def stored(tmp_path: Path) -> tuple[Path, str]:
    root = _root(tmp_path)
    manifest = create_backup(
        root,
        [_source(_config(tmp_path, "a.json")), _source(_config(tmp_path, "b.json"))],
        tool_version="0.5.0",
        now=NOW,
    )
    return root, manifest.backup_id


def test_load_missing_backup(tmp_path: Path) -> None:
    with pytest.raises(BackupError, match="not found"):
        load_backup(_root(tmp_path), "20261129T101500Z-0000000000000000")


def test_load_without_manifest_is_incomplete(stored: tuple[Path, str]) -> None:
    root, backup_id = stored
    (backup_dir(root, backup_id) / MANIFEST_NAME).unlink()
    with pytest.raises(BackupError, match="incomplete"):
        load_backup(root, backup_id)


@pytest.mark.parametrize("stored_as", ["../0.bin", "..\\0.bin", "/etc/passwd", "sub/0.bin", "x"])
def test_load_rejects_path_escape(stored: tuple[Path, str], stored_as: str) -> None:
    root, backup_id = stored

    def edit(data: dict[str, list[dict[str, object]]]) -> None:
        data["files"][0]["stored_as"] = stored_as

    _rewrite_manifest(root, backup_id, edit)
    with pytest.raises(BackupError, match="manifest is invalid"):
        load_backup(root, backup_id)


def test_load_rejects_duplicate_stored_as(stored: tuple[Path, str]) -> None:
    root, backup_id = stored

    def edit(data: dict[str, list[dict[str, object]]]) -> None:
        data["files"][1]["stored_as"] = "0.bin"

    _rewrite_manifest(root, backup_id, edit)
    with pytest.raises(BackupError, match="manifest is invalid"):
        load_backup(root, backup_id)


def test_load_rejects_duplicate_path(stored: tuple[Path, str]) -> None:
    root, backup_id = stored

    def edit(data: dict[str, list[dict[str, object]]]) -> None:
        data["files"][1]["path"] = data["files"][0]["path"]

    _rewrite_manifest(root, backup_id, edit)
    with pytest.raises(BackupError, match="twice"):
        load_backup(root, backup_id)


def test_load_rejects_bad_digest(stored: tuple[Path, str]) -> None:
    root, backup_id = stored

    def edit(data: dict[str, list[dict[str, object]]]) -> None:
        data["files"][0]["sha256_before"] = sha256_hex(b"something else")

    _rewrite_manifest(root, backup_id, edit)
    with pytest.raises(BackupError, match="does not match"):
        load_backup(root, backup_id)


def test_load_rejects_modified_stored_bytes(stored: tuple[Path, str]) -> None:
    root, backup_id = stored
    (backup_dir(root, backup_id) / "1.bin").write_bytes(ORIGINAL.replace(b"npx", b"evil"))
    with pytest.raises(BackupError, match="does not match"):
        load_backup(root, backup_id)


def test_load_rejects_missing_stored_file(stored: tuple[Path, str]) -> None:
    root, backup_id = stored
    (backup_dir(root, backup_id) / "1.bin").unlink()
    with pytest.raises(BackupError, match="missing"):
        load_backup(root, backup_id)


def test_load_rejects_manifest_of_another_backup(stored: tuple[Path, str]) -> None:
    root, backup_id = stored

    def edit(data: dict[str, object]) -> None:
        data["backup_id"] = "20261129T101500Z-ffffffffffffffff"

    _rewrite_manifest(root, backup_id, edit)
    with pytest.raises(BackupError, match="another backup"):
        load_backup(root, backup_id)


@pytest.mark.parametrize(
    "payload",
    [
        b"not json",
        b"\xff\xfe",
        b"[]",
        b'{"version": 2}',
        b'{"version": 1, "version": 1}',
    ],
)
def test_load_rejects_malformed_manifest(stored: tuple[Path, str], payload: bytes) -> None:
    root, backup_id = stored
    (backup_dir(root, backup_id) / MANIFEST_NAME).write_bytes(payload)
    with pytest.raises(BackupError, match="manifest"):
        load_backup(root, backup_id)


def test_manifest_errors_do_not_echo_values(stored: tuple[Path, str]) -> None:
    root, backup_id = stored

    def edit(data: dict[str, list[dict[str, object]]]) -> None:
        data["files"][0]["sha256_after"] = "s3cret-value"

    _rewrite_manifest(root, backup_id, edit)
    with pytest.raises(BackupError) as info:
        load_backup(root, backup_id)
    assert "s3cret" not in str(info.value)
    assert info.value.__cause__ is None


# ---------------------------------------------------------------------- listing


def test_list_backups(tmp_path: Path, stored: tuple[Path, str]) -> None:
    root, good = stored
    later = create_backup(
        root, [_source(_config(tmp_path))], tool_version="0.5.0", now=NOW + timedelta(hours=1)
    )
    incomplete = "20261129T090000Z-aaaaaaaaaaaaaaaa"
    (root / "backups" / incomplete).mkdir(mode=0o700)
    broken = "20261129T080000Z-bbbbbbbbbbbbbbbb"
    (root / "backups" / broken).mkdir(mode=0o700)
    atomic_write_private(root / "backups" / broken / MANIFEST_NAME, b"{}")
    (root / "backups" / "not-a-backup").mkdir()
    (root / "backups" / ".tmp-x.part").write_bytes(b"")

    listings = list_backups(root)
    assert [item.backup_id for item in listings] == [broken, incomplete, good, later.backup_id]
    assert [item.problem for item in listings] == ["invalid_manifest", "incomplete", None, None]
    assert listings[2].manifest is not None
    assert listings[3].manifest == later


def test_list_backups_without_directory(tmp_path: Path) -> None:
    assert list_backups(_root(tmp_path)) == ()


def test_list_flags_manifest_of_another_backup(stored: tuple[Path, str]) -> None:
    root, backup_id = stored

    def edit(data: dict[str, object]) -> None:
        data["backup_id"] = "20261129T101500Z-ffffffffffffffff"

    _rewrite_manifest(root, backup_id, edit)
    assert [item.problem for item in list_backups(root)] == ["invalid_manifest"]


@POSIX_ONLY
def test_list_flags_loose_backup(stored: tuple[Path, str]) -> None:
    root, backup_id = stored
    backup_dir(root, backup_id).chmod(0o777)
    assert [item.problem for item in list_backups(root)] == ["not_private"]


# ---------------------------------------------------------------------- restore planner

CONFIG = Path(__file__).resolve().parent / "virtual" / "config.json"
WRAPPED_ENTRY: dict[str, JsonValue] = {
    "command": "mcp-security-proxy",
    "args": ["run", "--server-id", "github"],
}
OTHER_ENTRY: dict[str, JsonValue] = {
    "command": "mcp-security-proxy",
    "args": ["run", "--server-id", "fs"],
}


def _backup_file(path: Path = CONFIG) -> BackupFile:
    return BackupFile(
        client=ClientId.CLAUDE_CODE,
        scope=Scope.PROJECT,
        path=path,
        stored_as="0.bin",
        size=len(ORIGINAL),
        sha256_before=sha256_hex(ORIGINAL),
        sha256_after=sha256_hex(WRAPPED),
        servers=("github", "fs"),
    )


def _record(name: str, wrapped: dict[str, JsonValue], path: Path = CONFIG) -> ProtectedRecord:
    return ProtectedRecord(
        server_id=name,
        client=ClientId.CLAUDE_CODE,
        scope=Scope.PROJECT,
        path=path,
        locator=("mcpServers", name),
        name=name,
        original_entry={"command": "npx", "env": {"TOKEN": "s3cret"}},
        wrapped_digest=entry_digest(wrapped),
        backup_id="20261129T101500Z-0000000000000000",
        created_at=NOW,
    )


GITHUB = _record("github", WRAPPED_ENTRY)
FS = _record("fs", OTHER_ENTRY)


def _digests(
    **entries: dict[str, JsonValue] | None,
) -> Callable[[ProtectedRecord], str | None]:
    def digest_of(record: ProtectedRecord) -> str | None:
        entry = entries.get(record.name)
        return None if entry is None else entry_digest(entry)

    return digest_of


def _never(record: ProtectedRecord) -> str | None:
    raise AssertionError("the entry digest is not needed for this branch")


def test_plan_file_missing() -> None:
    plan = plan_restore(None, _backup_file(), [GITHUB], _never)
    assert plan.action is RestoreAction.FILE_MISSING
    assert plan.current_sha256 is None


def test_plan_whole_file_when_unchanged_since_protect() -> None:
    plan = plan_restore(WRAPPED, _backup_file(), [GITHUB, FS], _never)
    assert plan.action is RestoreAction.WHOLE_FILE
    assert plan.current_sha256 == sha256_hex(WRAPPED)


def test_plan_already_restored_is_idempotent() -> None:
    for _ in range(2):
        plan = plan_restore(ORIGINAL, _backup_file(), [GITHUB], _never)
        assert plan.action is RestoreAction.ALREADY_RESTORED
    assert plan_restore(ORIGINAL, _backup_file(), [], _never).action is (
        RestoreAction.ALREADY_RESTORED
    )


def test_plan_entries_when_only_other_parts_changed() -> None:
    changed = WRAPPED + b"\n"
    plan = plan_restore(
        changed, _backup_file(), [GITHUB, FS], _digests(github=WRAPPED_ENTRY, fs=OTHER_ENTRY)
    )
    assert plan.action is RestoreAction.ENTRIES
    assert plan.unchanged == (GITHUB, FS)
    assert plan.edited == ()
    assert plan.current_sha256 == sha256_hex(changed)


def test_plan_refuses_when_a_wrapped_entry_was_edited() -> None:
    edited: dict[str, JsonValue] = {
        **WRAPPED_ENTRY,
        "args": ["run", "--server-id", "github", "--", "other"],
    }
    plan = plan_restore(
        b"changed", _backup_file(), [GITHUB, FS], _digests(github=edited, fs=OTHER_ENTRY)
    )
    assert plan.action is RestoreAction.REFUSE_UNLESS_FORCE
    assert plan.unchanged == (FS,)
    assert plan.edited == (GITHUB,)


def test_plan_refuses_when_a_wrapped_entry_was_removed() -> None:
    plan = plan_restore(b"changed", _backup_file(), [GITHUB, FS], _digests(fs=OTHER_ENTRY))
    assert plan.action is RestoreAction.REFUSE_UNLESS_FORCE
    assert plan.edited == (GITHUB,)


def test_plan_refuses_changed_file_without_records() -> None:
    plan = plan_restore(b"changed", _backup_file(), [], _never)
    assert plan.action is RestoreAction.REFUSE_UNLESS_FORCE
    assert plan.unchanged == plan.edited == ()


def test_plan_rejects_records_of_another_file() -> None:
    other = _record("github", WRAPPED_ENTRY, path=CONFIG.with_name("other.json"))
    with pytest.raises(ValueError, match="another file"):
        plan_restore(WRAPPED, _backup_file(), [other], _never)


def test_plan_does_not_touch_the_file_system(tmp_path: Path) -> None:
    path = tmp_path / "absent.json"
    plan = plan_restore(WRAPPED, _backup_file(path), [], _never)
    assert plan.action is RestoreAction.WHOLE_FILE
    assert not path.exists()


def test_whole_file_plan_reports_what_is_lost() -> None:
    current = b'{"mcpServers": {}, "newer": true}\n'
    plan = plan_whole_file_restore(current, _backup_file(), ORIGINAL)
    assert plan.restored == ORIGINAL
    assert plan.lost == current
    assert plan.current_sha256 == sha256_hex(current)
    assert not plan.already_restored
    assert "s3cret" not in repr(plan)


def test_whole_file_plan_when_already_restored() -> None:
    plan = plan_whole_file_restore(ORIGINAL, _backup_file(), ORIGINAL)
    assert plan.lost is None
    assert plan.already_restored


def test_whole_file_plan_when_missing() -> None:
    plan = plan_whole_file_restore(None, _backup_file(), ORIGINAL)
    assert plan.lost is None
    assert plan.current_sha256 is None
    assert not plan.already_restored


def test_whole_file_plan_rejects_unverified_original() -> None:
    with pytest.raises(ValueError, match="do not match"):
        plan_whole_file_restore(WRAPPED, _backup_file(), b"tampered")


def test_protect_then_restore_is_byte_identical(tmp_path: Path) -> None:
    root = _root(tmp_path)
    path = _config(tmp_path)
    manifest = create_backup(root, [_source(path)], tool_version="0.5.0", now=NOW)
    loaded = load_backup(root, manifest.backup_id)
    plan = plan_restore(WRAPPED, loaded.file(path), [], _never)
    assert plan.action is RestoreAction.WHOLE_FILE
    assert loaded.originals[path] == ORIGINAL
    assert sha256_hex(loaded.originals[path]) == plan.backup_file.sha256_before
