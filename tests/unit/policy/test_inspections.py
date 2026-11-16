"""The JSON inspection-record store (ADR-0009 point 16; plan section 4.12)."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import platformdirs
import pytest

from mcp_security_proxy.core import (
    InspectionStore,
    ToolDescriptor,
    ToolInspectionRecord,
    ToolInspectionState,
)
from mcp_security_proxy.policy.inspections import (
    InspectionStoreError,
    JsonInspectionStore,
    default_inspections_path,
)
from mcp_security_proxy.policy.pinning import JsonPinStore

TOOL = ToolDescriptor(server_id="fs", name="read_file", description="SENTINEL_DESCRIPTION")
WHEN = datetime(2026, 11, 15, 12, 0, tzinfo=UTC)


def record(
    *,
    tool: ToolDescriptor = TOOL,
    config_id: str = "cfg-1",
    state: ToolInspectionState = ToolInspectionState.PASSED,
    score: float = 0.01,
) -> ToolInspectionRecord:
    return ToolInspectionRecord(
        server_id=tool.server_id,
        tool_name=tool.name,
        fingerprint=tool.fingerprint(),
        config_id=config_id,
        state=state,
        score=score,
        profile_id="stub",
        recorded_at=WHEN,
    )


def test_store_satisfies_the_core_protocol(tmp_path: Path) -> None:
    store: InspectionStore = JsonInspectionStore(tmp_path / "inspections.json")
    assert store.get("fs", "read_file", TOOL.fingerprint(), "cfg-1") is None


def test_construction_touches_nothing_and_missing_file_is_empty(tmp_path: Path) -> None:
    path = tmp_path / "state" / "inspections.json"
    store = JsonInspectionStore(path)
    store.validate()
    assert store.get("fs", "read_file", TOOL.fingerprint(), "cfg-1") is None
    assert not path.parent.exists()


def test_put_then_get_round_trips_across_instances(tmp_path: Path) -> None:
    path = tmp_path / "state" / "inspections.json"
    stored = record()
    JsonInspectionStore(path).put(stored)
    assert JsonInspectionStore(path).get("fs", "read_file", TOOL.fingerprint(), "cfg-1") == stored
    assert list(path.parent.iterdir()) == [path]  # no temporary file left behind


@pytest.mark.parametrize(
    ("server", "tool", "fingerprint", "config"),
    [
        ("other", "read_file", TOOL.fingerprint(), "cfg-1"),
        ("fs", "other", TOOL.fingerprint(), "cfg-1"),
        ("fs", "read_file", "b" * 64, "cfg-1"),
        ("fs", "read_file", TOOL.fingerprint(), "cfg-2"),
    ],
)
def test_every_key_part_must_match(
    tmp_path: Path, server: str, tool: str, fingerprint: str, config: str
) -> None:
    store = JsonInspectionStore(tmp_path / "inspections.json")
    store.put(record())
    assert store.get(server, tool, fingerprint, config) is None


def test_put_replaces_only_the_same_key(tmp_path: Path) -> None:
    store = JsonInspectionStore(tmp_path / "inspections.json")
    changed = TOOL.model_copy(update={"description": "changed"})
    store.put(record())
    store.put(record(tool=changed))
    store.put(record(config_id="cfg-2"))
    flagged = record(state=ToolInspectionState.FLAGGED, score=0.97)
    store.put(flagged)
    assert store.get("fs", "read_file", TOOL.fingerprint(), "cfg-1") == flagged
    assert store.get("fs", "read_file", changed.fingerprint(), "cfg-1") == record(tool=changed)
    assert store.get("fs", "read_file", TOOL.fingerprint(), "cfg-2") == record(config_id="cfg-2")
    payload = json.loads(store.path.read_text(encoding="utf-8"))
    assert len(payload["records"]) == 3


def test_file_format_holds_no_descriptor_text(tmp_path: Path) -> None:
    path = tmp_path / "inspections.json"
    JsonInspectionStore(path).put(record())
    payload = json.loads(path.read_text(encoding="utf-8"))
    assert set(payload) == {"version", "records"}
    assert payload["version"] == 1
    assert set(payload["records"][0]) == set(ToolInspectionRecord.model_fields)
    assert "SENTINEL_DESCRIPTION" not in path.read_text(encoding="utf-8")


def test_repinning_never_touches_inspection_records(tmp_path: Path) -> None:
    inspections = JsonInspectionStore(tmp_path / "inspections.json")
    pins = JsonPinStore(tmp_path / "pins.json")
    flagged = record(state=ToolInspectionState.FLAGGED, score=0.97)
    inspections.put(flagged)
    before = inspections.path.read_bytes()
    pins.check(TOOL)
    pins.repin(TOOL.model_copy(update={"description": "changed"}))
    pins.repin(TOOL)
    assert inspections.path.read_bytes() == before
    assert inspections.get("fs", "read_file", TOOL.fingerprint(), "cfg-1") == flagged


def test_default_path_is_next_to_the_pins_in_a_separate_file(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(platformdirs, "user_state_path", lambda *args, **kwargs: tmp_path)
    assert default_inspections_path() == tmp_path / "inspections.json"
    assert JsonInspectionStore().path == tmp_path / "inspections.json"
    assert JsonPinStore().path.parent == JsonInspectionStore().path.parent
    assert JsonPinStore().path != JsonInspectionStore().path


VALID = record().model_dump(mode="json")


@pytest.mark.parametrize(
    "content",
    [
        "not json",
        "[]",
        "{}",
        '{"version": 2, "records": []}',
        '{"version": "1", "records": []}',
        '{"version": true, "records": []}',
        '{"version": 1, "records": [], "extra": 1}',
        '{"version": 1, "version": 1, "records": []}',
        json.dumps({"version": 1, "records": [VALID, VALID]}),
        json.dumps({"version": 1, "records": [{**VALID, "state": "awaiting_inspection"}]}),
        json.dumps({"version": 1, "records": [{**VALID, "score": 1.5}]}),
        json.dumps({"version": 1, "records": [{**VALID, "fingerprint": "abc"}]}),
        json.dumps({"version": 1, "records": [{**VALID, "recorded_at": "2026-11-15T12:00:00"}]}),
        json.dumps({"version": 1, "records": [{**VALID, "text": "x"}]}),
        "[" * 100_000,
    ],
)
def test_corrupt_store_is_never_reset(tmp_path: Path, content: str) -> None:
    path = tmp_path / "inspections.json"
    path.write_text(content, encoding="utf-8")
    store = JsonInspectionStore(path)
    with pytest.raises(InspectionStoreError, match="Invalid inspection store"):
        store.validate()
    with pytest.raises(InspectionStoreError):
        store.get("fs", "read_file", TOOL.fingerprint(), "cfg-1")
    with pytest.raises(InspectionStoreError):
        store.put(record())
    assert path.read_text(encoding="utf-8") == content


def test_unreadable_store_raises(tmp_path: Path) -> None:
    store = JsonInspectionStore(tmp_path)  # a directory cannot be read as a file
    with pytest.raises(InspectionStoreError, match="Cannot read inspection store"):
        store.validate()
    bad = tmp_path / "bad.json"
    bad.write_bytes(b"\xff\xfe")
    with pytest.raises(InspectionStoreError):
        JsonInspectionStore(bad).validate()


def test_unwritable_store_raises_without_leaving_files(tmp_path: Path) -> None:
    blocker = tmp_path / "file"
    blocker.write_text("x", encoding="utf-8")
    store = JsonInspectionStore(blocker / "inspections.json")  # parent is a file
    # Windows reports the missing parent as absent, so the write fails; Linux raises
    # NotADirectoryError on the read first. Both fail closed with the store error.
    with pytest.raises(InspectionStoreError, match=r"Cannot (read|write) inspection store"):
        store.put(record())
    assert sorted(path.name for path in tmp_path.iterdir()) == ["file"]


def test_put_refuses_anything_but_a_record(tmp_path: Path) -> None:
    store = JsonInspectionStore(tmp_path / "inspections.json")
    with pytest.raises(TypeError):
        store.put(VALID)  # type: ignore[arg-type]
    assert not store.path.exists()
