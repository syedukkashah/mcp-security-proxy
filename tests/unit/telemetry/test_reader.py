"""The bounded, read-only event reader behind ``status`` (ADR-0016 decision 12)."""

from __future__ import annotations

import json
import os
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from mcp_security_proxy.core import DecisionLayer, EventType, SecurityEvent, Verdict
from mcp_security_proxy.telemetry import JsonlEventSink
from mcp_security_proxy.telemetry.reader import ReaderLimits, summarise_events

NOW = datetime(2026, 11, 29, 12, 0, tzinfo=UTC)
SECRET = "event-secret-91d4"  # noqa: S105 (a fake value the tests look for)


def _event(
    server_id: str = "gh",
    *,
    kind: str = "call_checked",
    verdict: str = "block",
    reasons: tuple[str, ...] = ("policy.no_rule",),
    at: datetime = NOW - timedelta(hours=1),
    **extra: object,
) -> dict[str, object]:
    return {
        "schema_version": 1,
        "timestamp": at.isoformat(),
        "session_id": "session-1",
        "event_type": kind,
        "server_id": server_id,
        "verdict": verdict,
        "layer": "policy",
        "reason_codes": list(reasons),
        **extra,
    }


def _line(event: object) -> bytes:
    return json.dumps(event).encode("utf-8") + b"\n"


def _write(events_dir: Path, day: str, name: str, *lines: bytes) -> Path:
    path = events_dir / day / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"".join(lines))
    return path


def _tree(root: Path) -> dict[Path, bytes]:
    return {
        Path(directory) / name: (Path(directory) / name).read_bytes()
        for directory, _dirs, files in os.walk(root)
        for name in files
    }


def test_missing_directory_is_an_empty_summary_and_creates_nothing(tmp_path: Path) -> None:
    summary = summarise_events(tmp_path / "events", NOW)
    assert not summary.exists
    assert summary.servers == ()
    assert not (tmp_path / "events").exists()


def test_naive_now_is_refused(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="timezone-aware"):
        summarise_events(tmp_path, datetime(2026, 11, 29, 12, 0))


def test_counts_blocks_per_server_with_kinds_and_top_reasons(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "2026-11-29",
        "a-1.jsonl",
        _line(_event("gh", reasons=("policy.no_rule",))),
        _line(_event("gh", reasons=("policy.no_rule", "pinning.changed"))),
        _line(_event("gh", kind="tools_checked", reasons=("pinning.changed",))),
        _line(_event("gh", kind="result_checked", reasons=("guard.injection",))),
        _line(_event("gh", reasons=("escalation.denied",))),
        _line(_event("db", kind="result_checked", reasons=("guard.injection",))),
    )
    _write(tmp_path, "2026-11-25", "b-2.jsonl", _line(_event("gh", reasons=("policy.no_rule",))))

    summary = summarise_events(tmp_path, NOW)

    assert summary.exists
    assert summary.files_read == 2
    assert summary.lines_skipped == 0
    assert not summary.truncated
    gh, db = summary.servers
    assert (gh.server_id, gh.blocks) == ("gh", 6)
    assert gh.kinds == (("call_checked", 4), ("result_checked", 1), ("tools_checked", 1))
    assert gh.reasons == (("policy.no_rule", 3), ("pinning.changed", 2), ("escalation.denied", 1))
    assert (db.server_id, db.blocks, db.reasons) == ("db", 1, (("guard.injection", 1),))


def test_only_blocks_in_the_window_count(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "2026-11-29",
        "a-1.jsonl",
        _line(_event(verdict="allow")),
        _line(_event(verdict="escalate")),
        # A control event's verdict judges a mode request, not a tool call.
        _line(_event(kind="approval_mode_control", reasons=("approval_mode.denied",))),
        _line(_event(at=NOW - timedelta(days=7, seconds=1))),
        _line(_event("kept", at=NOW - timedelta(days=6, hours=23))),
    )
    _write(tmp_path, "2026-11-20", "old-1.jsonl", _line(_event("old")))

    summary = summarise_events(tmp_path, NOW)

    assert [s.server_id for s in summary.servers] == ["kept"]
    assert summary.files_read == 1  # the old day directory is never opened
    assert summary.lines_skipped == 0


@pytest.mark.parametrize(
    "line",
    [
        b"not json\n",
        b"[1, 2]\n",
        b"\xff\xfe\n",
        _line(_event("bad id with spaces")),
        _line(_event("x" * 65)),
        _line(_event(reasons=("Not A Code",))),
        _line(_event(reasons=("x" * 200 + ".y",))),
        _line({**_event(), "reason_codes": "policy.no_rule"}),
        _line(_event(kind="unknown_kind")),
        _line({**_event(), "timestamp": "2026-11-29T11:00:00"}),  # naive
        _line({**_event(), "timestamp": 5}),
        _line({k: v for k, v in _event().items() if k != "server_id"}),
        b"[" * 50_000 + b"\n",  # deep nesting must not raise
    ],
)
def test_malformed_lines_are_skipped_and_counted(tmp_path: Path, line: bytes) -> None:
    _write(tmp_path, "2026-11-29", "a-1.jsonl", line, _line(_event("gh")))

    summary = summarise_events(tmp_path, NOW)

    assert summary.lines_skipped == 1
    assert [(s.server_id, s.blocks) for s in summary.servers] == [("gh", 1)]


def test_truncated_last_line_is_skipped(tmp_path: Path) -> None:
    whole = _line(_event("gh"))
    _write(tmp_path, "2026-11-29", "a-1.jsonl", whole, whole[: len(whole) // 2])

    summary = summarise_events(tmp_path, NOW)

    assert summary.lines_skipped == 1
    assert summary.servers[0].blocks == 1
    assert not summary.truncated


def test_oversized_line_is_skipped_and_reading_goes_on(tmp_path: Path) -> None:
    huge = _line(_event("gh", tool_name="t" * 2000))
    _write(tmp_path, "2026-11-29", "a-1.jsonl", huge, _line(_event("db")))

    summary = summarise_events(tmp_path, NOW, limits=ReaderLimits(max_line_bytes=1024))

    assert summary.lines_skipped == 1
    assert [s.server_id for s in summary.servers] == ["db"]


def test_byte_cap_reads_the_start_of_a_file_and_flags_truncation(tmp_path: Path) -> None:
    line = _line(_event("gh"))
    _write(tmp_path, "2026-11-29", "a-1.jsonl", *([line] * 10))

    summary = summarise_events(tmp_path, NOW, limits=ReaderLimits(max_file_bytes=len(line) * 3 + 5))

    assert summary.truncated
    assert summary.servers[0].blocks == 3
    assert summary.lines_skipped == 0  # the piece cut at the cap is not judged


def test_file_cap_keeps_the_newest_day(tmp_path: Path) -> None:
    _write(tmp_path, "2026-11-29", "a-1.jsonl", _line(_event("newest")))
    _write(tmp_path, "2026-11-28", "a-1.jsonl", _line(_event("older")))

    summary = summarise_events(tmp_path, NOW, limits=ReaderLimits(max_files=1))

    assert summary.truncated
    assert summary.files_read == 1
    assert [s.server_id for s in summary.servers] == ["newest"]


def test_line_cap_stops_reading(tmp_path: Path) -> None:
    _write(tmp_path, "2026-11-29", "a-1.jsonl", *([_line(_event("gh"))] * 5))
    _write(tmp_path, "2026-11-28", "a-1.jsonl", _line(_event("db")))

    summary = summarise_events(tmp_path, NOW, limits=ReaderLimits(max_lines=3))

    assert summary.truncated
    assert [(s.server_id, s.blocks) for s in summary.servers] == [("gh", 3)]


def test_top_reasons_are_capped(tmp_path: Path) -> None:
    reasons = ("a.one", "b.two", "c.three", "d.four", "e.five")
    _write(tmp_path, "2026-11-29", "a-1.jsonl", _line(_event(reasons=reasons)))

    summary = summarise_events(tmp_path, NOW, limits=ReaderLimits(top_reasons=2))

    assert summary.servers[0].reasons == (("a.one", 1), ("b.two", 1))


def test_other_names_and_entries_are_ignored(tmp_path: Path) -> None:
    _write(tmp_path, "2026-11-29", "notes.txt", _line(_event("txt")))
    _write(tmp_path, "not-a-day", "a-1.jsonl", _line(_event("odd")))
    _write(tmp_path, "2026-13-45", "a-1.jsonl", _line(_event("invalid-date")))
    (tmp_path / "2026-11-29" / "dir.jsonl").mkdir()
    _write(tmp_path, "2026-11-29", "a-1.jsonl", _line(_event("gh")))

    summary = summarise_events(tmp_path, NOW)

    assert [s.server_id for s in summary.servers] == ["gh"]
    assert summary.files_read == 1
    assert summary.files_unreadable == 0


@pytest.mark.skipif(sys.platform == "win32", reason="symbolic links need privileges on Windows")
def test_linked_event_files_are_not_followed(tmp_path: Path) -> None:
    target = _write(tmp_path / "elsewhere", "x", "t.jsonl", _line(_event("linked")))
    events = tmp_path / "events"
    (events / "2026-11-29").mkdir(parents=True)
    (events / "2026-11-29" / "a-1.jsonl").symlink_to(target)

    summary = summarise_events(events, NOW)

    assert summary.servers == ()


def test_only_ids_kinds_and_reason_codes_leave_the_reader(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "2026-11-29",
        f"{SECRET}-1.jsonl",
        _line(
            _event(
                "gh",
                tool_name=SECRET,
                session_id=SECRET,
                content={"length": 1, "sha256": "0" * 64},
                extra_field=SECRET,
            )
        ),
    )

    summary = summarise_events(tmp_path, NOW)

    assert summary.servers[0].blocks == 1
    assert SECRET not in repr(summary.servers)
    assert SECRET not in repr(summary)


def test_reads_what_the_real_sink_writes_and_changes_nothing(tmp_path: Path) -> None:
    def event(server_id: str, event_type: EventType, verdict: Verdict) -> SecurityEvent:
        return SecurityEvent(
            timestamp=NOW - timedelta(minutes=5),
            session_id="session-1",
            event_type=event_type,
            server_id=server_id,
            tool_name="read_file",
            verdict=verdict,
            layer=DecisionLayer.POLICY,
            reason_codes=("policy.no_rule",),
        )

    with JsonlEventSink(tmp_path / "2026-11-29" / "s-0123456789ab.jsonl") as sink:
        sink.emit(event("gh", EventType.CALL_CHECKED, Verdict.BLOCK))
        sink.emit(event("gh", EventType.TOOLS_CHECKED, Verdict.BLOCK))
        sink.emit(event("gh", EventType.CALL_CHECKED, Verdict.ALLOW))
    before = _tree(tmp_path)

    summary = summarise_events(tmp_path, NOW)

    assert [(s.server_id, s.blocks) for s in summary.servers] == [("gh", 2)]
    assert summary.lines_skipped == 0
    assert _tree(tmp_path) == before
