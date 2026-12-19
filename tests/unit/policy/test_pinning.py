import json
import os
from datetime import datetime, timedelta
from pathlib import Path

import platformdirs
import pytest

from mcp_security_proxy.core import IdentityStore, ToolDescriptor, TrustStatus
from mcp_security_proxy.policy import pinning
from mcp_security_proxy.policy.pinning import JsonPinStore, PinStoreError

TOOL = ToolDescriptor(server_id="fs", name="read_file", description="original")
CHANGED = TOOL.model_copy(update={"description": "changed"})


def test_new_pinned_changed_and_no_implicit_overwrite(tmp_path: Path) -> None:
    path = tmp_path / "state" / "pins.json"
    store: IdentityStore = JsonPinStore(path)
    assert not path.parent.exists()
    assert store.check(TOOL) == TrustStatus.NEW
    saved = path.read_bytes()
    assert store.check(TOOL) == TrustStatus.PINNED
    assert store.check(CHANGED) == TrustStatus.CHANGED
    assert path.read_bytes() == saved
    assert JsonPinStore(path).check(CHANGED) == TrustStatus.CHANGED
    assert JsonPinStore(path).check(TOOL) == TrustStatus.PINNED
    assert list(path.parent.iterdir()) == [path]


def test_file_format_and_timestamp(tmp_path: Path) -> None:
    path = tmp_path / "pins.json"
    JsonPinStore(path).check(TOOL)
    payload = json.loads(path.read_text(encoding="utf-8"))
    assert set(payload) == {"version", "pins"}
    assert payload["version"] == 1
    pin = payload["pins"][TOOL.server_id][TOOL.name]
    assert set(pin) == {"fingerprint", "first_seen"}
    assert pin["fingerprint"] == TOOL.fingerprint()
    timestamp = datetime.fromisoformat(pin["first_seen"])
    assert timestamp.utcoffset() == timedelta(0)
    assert "original" not in path.read_text(encoding="utf-8")


def test_repin_overwrites_only_one_entry_and_persists(tmp_path: Path) -> None:
    path = tmp_path / "pins.json"
    store = JsonPinStore(path)
    other_tool = TOOL.model_copy(update={"name": "other_tool"})
    other_server = TOOL.model_copy(update={"server_id": "mail"})
    for descriptor in (TOOL, other_tool, other_server):
        assert store.check(descriptor) == TrustStatus.NEW
    before = json.loads(path.read_text(encoding="utf-8"))
    store.repin(CHANGED)
    after = json.loads(path.read_text(encoding="utf-8"))
    assert after["pins"]["fs"]["other_tool"] == before["pins"]["fs"]["other_tool"]
    assert after["pins"]["mail"] == before["pins"]["mail"]
    assert JsonPinStore(path).check(CHANGED) == TrustStatus.PINNED
    assert JsonPinStore(path).check(TOOL) == TrustStatus.CHANGED
    assert list(tmp_path.iterdir()) == [path]


def test_repin_can_accept_first_sighting(tmp_path: Path) -> None:
    path = tmp_path / "new" / "pins.json"
    JsonPinStore(path).repin(TOOL)
    assert JsonPinStore(path).check(TOOL) == TrustStatus.PINNED


def test_repin_keeps_first_seen_of_an_existing_pin(tmp_path: Path) -> None:
    path = tmp_path / "pins.json"
    store = JsonPinStore(path)
    store.check(TOOL)
    before = json.loads(path.read_text(encoding="utf-8"))["pins"]["fs"][TOOL.name]
    store.repin(CHANGED)
    after = json.loads(path.read_text(encoding="utf-8"))["pins"]["fs"][TOOL.name]
    assert after["first_seen"] == before["first_seen"]
    assert after["fingerprint"] != before["fingerprint"]


def test_pinned_tools_lists_every_pin_with_first_seen(tmp_path: Path) -> None:
    path = tmp_path / "pins.json"
    store = JsonPinStore(path)
    assert store.pinned_tools() == ()
    other_server = TOOL.model_copy(update={"server_id": "mail"})
    for descriptor in (other_server, TOOL):
        store.check(descriptor)
    listed = JsonPinStore(path).pinned_tools()
    assert [(pin.server_id, pin.tool_name) for pin in listed] == [
        ("fs", TOOL.name),
        ("mail", TOOL.name),
    ]
    assert all(pin.first_seen.utcoffset() == timedelta(0) for pin in listed)


def test_pinned_tools_refuses_a_corrupt_store(tmp_path: Path) -> None:
    path = tmp_path / "pins.json"
    path.write_text("{not json", encoding="utf-8")
    with pytest.raises(PinStoreError):
        JsonPinStore(path).pinned_tools()


def test_each_check_and_repin_rereads_other_instance_updates(tmp_path: Path) -> None:
    path = tmp_path / "pins.json"
    first = JsonPinStore(path)
    second = JsonPinStore(path)
    assert first.check(TOOL) == TrustStatus.NEW
    assert second.check(TOOL) == TrustStatus.PINNED
    second.repin(CHANGED)
    assert first.check(TOOL) == TrustStatus.CHANGED
    other = TOOL.model_copy(update={"name": "other"})
    first.repin(other)
    assert second.check(CHANGED) == TrustStatus.PINNED
    assert second.check(other) == TrustStatus.PINNED


def test_default_path_selection_never_touches_real_state(monkeypatch: pytest.MonkeyPatch) -> None:
    expected = platformdirs.user_state_path("mcp-security-proxy", appauthor=False) / "pins.json"

    def forbidden(*args: object, **kwargs: object) -> None:
        pytest.fail("construction accessed the filesystem")

    monkeypatch.setattr(Path, "mkdir", forbidden)
    monkeypatch.setattr(Path, "read_text", forbidden)
    monkeypatch.setattr(Path, "write_text", forbidden)
    assert JsonPinStore().path == expected


def test_atomic_write_fsyncs_before_same_directory_replace(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "state" / "pins.json"
    fsync = os.fsync
    replace = os.replace
    events: list[str] = []

    def record_fsync(fd: int) -> None:
        temporary = next(path.parent.glob(".pins.json.*.tmp"))
        assert json.loads(temporary.read_text(encoding="utf-8"))["version"] == 1
        events.append("fsync")
        fsync(fd)

    def record_replace(source: Path, target: Path) -> None:
        assert events == ["fsync"]
        assert source.parent == target.parent == path.parent
        # Complete JSON is readable before replacement; Windows also proves the
        # temporary handle is closed, since replacing an open file would fail.
        assert json.loads(source.read_text(encoding="utf-8"))["version"] == 1
        events.append("replace")
        replace(source, target)

    monkeypatch.setattr(pinning.os, "fsync", record_fsync)
    monkeypatch.setattr(pinning.os, "replace", record_replace)
    assert JsonPinStore(path).check(TOOL) == TrustStatus.NEW
    assert events == ["fsync", "replace"]
    assert list(path.parent.iterdir()) == [path]


@pytest.mark.parametrize("failing_operation", ["fsync", "replace"])
def test_atomic_write_failure_preserves_old_file_and_cleans_temp(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failing_operation: str
) -> None:
    path = tmp_path / "pins.json"
    store = JsonPinStore(path)
    store.check(TOOL)
    original = path.read_bytes()

    def fail(*args: object) -> None:
        raise OSError("simulated write failure")

    monkeypatch.setattr(pinning.os, failing_operation, fail)
    with pytest.raises(PinStoreError, match="Cannot write pin store"):
        store.repin(CHANGED)
    assert path.read_bytes() == original
    assert list(tmp_path.iterdir()) == [path]


@pytest.mark.parametrize(
    "contents",
    [
        "not json",
        "{",
        "[]",
        "null",
        "{}",
        '{"version":2,"pins":{}}',
        '{"version":true,"pins":{}}',
        '{"version":1.0,"pins":{}}',
        '{"version":1,"pins":[]}',
        '{"version":1,"pins":{"fs":[]}}',
        '{"version":1,"pins":{"fs":{"read_file":{}}}}',
        '{"version":1,"pins":{"fs":{"read_file":{"fingerprint":"bad","first_seen":"bad"}}}}',
        '{"version":1,"pins":{"fs":{"read_file":null}}}',
        '{"version":1,"pins":{"":{}}}',
        '{"version":1,"pins":{"fs":{"":{}}}}',
        '{"version":1,"pins":{},"unknown":true}',
        '{"version":1,"pins":{},"pins":{}}',
        "[" * 2_000 + "]" * 2_000,
    ],
)
def test_invalid_stores_fail_closed_without_reset(tmp_path: Path, contents: str) -> None:
    path = tmp_path / "pins.json"
    path.write_text(contents, encoding="utf-8")
    store = JsonPinStore(path)
    for operation in (store.check, store.repin):
        with pytest.raises(PinStoreError, match="Invalid pin store"):
            operation(TOOL)
        assert path.read_text(encoding="utf-8") == contents


@pytest.mark.parametrize(
    "entry",
    [
        {"fingerprint": "z" * 64, "first_seen": "2026-11-06T00:00:00+00:00"},
        {"fingerprint": "a" * 63, "first_seen": "2026-11-06T00:00:00+00:00"},
        {"fingerprint": "a" * 64, "first_seen": "2026-11-06T00:00:00"},
        {"fingerprint": "a" * 64, "first_seen": "2026-11-06T01:00:00+01:00"},
        {"fingerprint": "a" * 64, "first_seen": "not a date"},
        {"fingerprint": "a" * 64, "first_seen": 123},
        {"fingerprint": "a" * 64, "first_seen": "2026-11-06T00:00:00Z", "extra": True},
    ],
)
def test_malformed_entries_fail_closed(tmp_path: Path, entry: dict[str, object]) -> None:
    path = tmp_path / "pins.json"
    path.write_text(
        json.dumps({"version": 1, "pins": {"fs": {"read_file": entry}}}), encoding="utf-8"
    )
    with pytest.raises(PinStoreError):
        JsonPinStore(path).check(TOOL)


def test_valid_z_timestamp(tmp_path: Path) -> None:
    path = tmp_path / "pins.json"
    entry = {"fingerprint": TOOL.fingerprint(), "first_seen": "2026-11-06T00:00:00Z"}
    path.write_text(
        json.dumps({"version": 1, "pins": {"fs": {"read_file": entry}}}), encoding="utf-8"
    )
    assert JsonPinStore(path).check(TOOL) == TrustStatus.PINNED


def test_unreadable_and_bad_encoding_fail_closed(tmp_path: Path) -> None:
    for operation in ("check", "repin"):
        with pytest.raises(PinStoreError, match="Cannot read pin store"):
            getattr(JsonPinStore(tmp_path), operation)(TOOL)
    path = tmp_path / "pins.json"
    path.write_bytes(b"\xff")
    with pytest.raises(PinStoreError):
        JsonPinStore(path).check(TOOL)


def test_permission_failure_is_not_treated_as_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def denied(*args: object, **kwargs: object) -> str:
        raise PermissionError("SENSITIVE_STORE_CONTENT")

    monkeypatch.setattr(Path, "read_text", denied)
    with pytest.raises(PinStoreError) as caught:
        JsonPinStore(tmp_path / "pins.json").check(TOOL)
    assert "SENSITIVE_STORE_CONTENT" not in str(caught.value)


def test_corruption_is_observed_after_a_successful_check(tmp_path: Path) -> None:
    path = tmp_path / "pins.json"
    store = JsonPinStore(path)
    store.check(TOOL)
    path.write_text("SENSITIVE_CORRUPT_CONTENT", encoding="utf-8")
    with pytest.raises(PinStoreError) as caught:
        store.check(TOOL)
    assert "SENSITIVE_CORRUPT_CONTENT" not in str(caught.value)


def test_uncreatable_parent_raises_store_error(tmp_path: Path) -> None:
    parent = tmp_path / "file-not-directory"
    parent.write_text("occupied", encoding="utf-8")
    with pytest.raises(PinStoreError):
        JsonPinStore(parent / "pins.json").repin(TOOL)
