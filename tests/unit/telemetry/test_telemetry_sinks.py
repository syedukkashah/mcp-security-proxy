"""Tests for the telemetry sinks (P1-04)."""

from __future__ import annotations

import threading
from datetime import UTC, datetime
from pathlib import Path

import pytest

from mcp_security_proxy.core import (
    ContentDigest,
    DecisionLayer,
    EventSink,
    EventType,
    ImpactClass,
    SecurityEvent,
    TrustStatus,
    Verdict,
)
from mcp_security_proxy.telemetry import JsonlEventSink, MemoryEventSink, NullEventSink


def _event(index: int = 0, **overrides: object) -> SecurityEvent:
    fields: dict[str, object] = {
        "timestamp": datetime(2026, 11, 6, 12, 0, tzinfo=UTC),
        "session_id": "session-1",
        "event_type": EventType.CALL_CHECKED,
        "server_id": "filesystem",
        "tool_name": f"tool_{index}",
        "verdict": Verdict.BLOCK,
        "layer": DecisionLayer.POLICY,
        "reason_codes": ("policy.rule_block",),
        "impact": ImpactClass.WRITE,
        "trust": TrustStatus.PINNED,
        "latency_ms": 1.5,
        "content": ContentDigest.of_text("some text"),
    }
    fields.update(overrides)
    return SecurityEvent.model_validate(fields)


def _read_events(path: Path) -> list[SecurityEvent]:
    text = path.read_text(encoding="utf-8")
    return [SecurityEvent.model_validate_json(line) for line in text.splitlines()]


# --------------------------------------------------------------------------- JSONL


def test_jsonl_creates_dirs_and_file_lazily(tmp_path: Path) -> None:
    path = tmp_path / "a" / "b" / "events.jsonl"
    sink = JsonlEventSink(path)
    assert sink.path == path
    assert not (tmp_path / "a").exists(), "nothing may be created before the first emit"

    sink.emit(_event())
    sink.close()

    assert path.is_file()


def test_jsonl_writes_one_valid_line_per_event_and_round_trips(tmp_path: Path) -> None:
    path = tmp_path / "events.jsonl"
    events = [_event(i) for i in range(5)]
    with JsonlEventSink(path) as sink:
        for event in events:
            sink.emit(event)

    raw = path.read_bytes()
    assert b"\r" not in raw, "lines must end in \\n on every OS"
    assert raw.endswith(b"\n")
    assert raw.count(b"\n") == len(events)
    assert _read_events(path) == events


def test_jsonl_flushes_after_every_event(tmp_path: Path) -> None:
    path = tmp_path / "events.jsonl"
    first, second = _event(1), _event(2)
    sink = JsonlEventSink(path)
    sink.emit(first)
    # Still open: the line must already be visible to another reader.
    assert _read_events(path) == [first]
    sink.emit(second)
    assert _read_events(path) == [first, second]
    sink.close()


def test_jsonl_escapes_newlines_inside_fields(tmp_path: Path) -> None:
    path = tmp_path / "events.jsonl"
    event = _event(session_id="line1\nline2\r\n")
    with JsonlEventSink(path) as sink:
        sink.emit(event)
    assert path.read_bytes().count(b"\n") == 1
    assert _read_events(path) == [event]


def test_jsonl_appends_to_an_existing_file(tmp_path: Path) -> None:
    path = tmp_path / "events.jsonl"
    first, second = _event(1), _event(2)
    with JsonlEventSink(path) as sink:
        sink.emit(first)
    with JsonlEventSink(path) as sink:
        sink.emit(second)
    assert _read_events(path) == [first, second]


def test_jsonl_concurrent_emits_do_not_interleave(tmp_path: Path) -> None:
    path = tmp_path / "events.jsonl"
    # Sized so that removing the lock reliably loses or tears lines: an out-of-tree mutation
    # run without the lock lost events in 8 of 8 trials at this load (see worklog P1-04-05).
    threads_count, per_thread = 16, 400
    barrier = threading.Barrier(threads_count)
    # Long-ish lines make a torn write more likely if the lock were missing.
    events = [
        [_event(t * per_thread + i, session_id=f"s{t}-" + "x" * 500) for i in range(per_thread)]
        for t in range(threads_count)
    ]

    with JsonlEventSink(path) as sink:

        def worker(batch: list[SecurityEvent]) -> None:
            barrier.wait()
            for event in batch:
                sink.emit(event)

        threads = [threading.Thread(target=worker, args=(batch,)) for batch in events]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

    written = _read_events(path)  # every line must parse as a whole event
    expected = [event for batch in events for event in batch]
    assert len(written) == len(expected)
    assert {e.event_id for e in written} == {e.event_id for e in expected}
    # Each thread's own events stay in its emission order.
    for batch in events:
        ids = {e.event_id for e in batch}
        assert [e for e in written if e.event_id in ids] == batch


def test_jsonl_close_is_idempotent_and_emit_after_close_raises(tmp_path: Path) -> None:
    path = tmp_path / "events.jsonl"
    sink = JsonlEventSink(path)
    sink.close()
    sink.close()
    with pytest.raises(ValueError, match="closed"):
        sink.emit(_event())
    assert not path.exists()


def test_jsonl_context_manager_closes(tmp_path: Path) -> None:
    path = tmp_path / "events.jsonl"
    with JsonlEventSink(path) as sink:
        sink.emit(_event())
    with pytest.raises(ValueError, match="closed"):
        sink.emit(_event())


def test_jsonl_write_failure_propagates(tmp_path: Path) -> None:
    # The parent "directory" is a file, so creating it fails; the error must surface.
    # Windows reports FileExistsError, POSIX reports NotADirectoryError (ENOTDIR).
    blocker = tmp_path / "blocker"
    blocker.write_text("", encoding="utf-8")
    sink = JsonlEventSink(blocker / "events.jsonl")
    with pytest.raises((FileExistsError, NotADirectoryError)):
        sink.emit(_event())
    sink.close()


# --------------------------------------------------------------------------- memory / null


def test_memory_sink_keeps_events_in_order() -> None:
    sink = MemoryEventSink()
    assert sink.events == []
    events = [_event(i) for i in range(3)]
    for event in events:
        sink.emit(event)
    assert sink.events == events


def test_null_sink_discards_events() -> None:
    sink = NullEventSink()
    assert sink.emit(_event()) is None


def test_sinks_satisfy_the_event_sink_protocol(tmp_path: Path) -> None:
    sinks: list[EventSink] = [
        JsonlEventSink(tmp_path / "e.jsonl"),
        MemoryEventSink(),
        NullEventSink(),
    ]
    for sink in sinks:
        assert callable(sink.emit)
