"""Tests for the default telemetry events path (P1-04, review fix O3)."""

from __future__ import annotations

import hashlib
import os
import re
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import Mock

import platformdirs
import pytest
from hypothesis import assume, given
from hypothesis import strategies as st

from mcp_security_proxy.telemetry import default_events_path

NOW = datetime(2026, 11, 6, 23, 59, tzinfo=UTC)
EVENTS_DIR = platformdirs.user_state_path("mcp-security-proxy", appauthor=False) / "events"
DAY_DIR = EVENTS_DIR / "2026-11-06"
SAFE_STEM = re.compile(r"[A-Za-z0-9_-]{1,64}-[0-9a-f]{12}")


def _file(prefix: str, session_id: str) -> Path:
    """The expected file: readable prefix plus 12 hex chars of the full original ID's SHA-256."""
    digest = hashlib.sha256(session_id.encode("utf-8", "surrogatepass")).hexdigest()
    return DAY_DIR / f"{prefix}-{digest[:12]}.jsonl"


@pytest.mark.parametrize("session_id", ["abc-123_XYZ", "s"])
def test_layout_for_a_plain_session_id(session_id: str) -> None:
    assert default_events_path(session_id, NOW) == _file(session_id, session_id)


def test_does_not_touch_the_file_system(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    state_root = tmp_path / "state"
    user_state_path = Mock(return_value=state_root)
    monkeypatch.setattr(platformdirs, "user_state_path", user_state_path)
    path = default_events_path("p1-04-path-test-no-create", NOW)
    user_state_path.assert_called_once_with("mcp-security-proxy", appauthor=False)
    assert path.parents[2] == state_root
    assert not state_root.exists()


@pytest.mark.parametrize(
    ("session_id", "prefix"),
    [
        ("../../x", "x"),
        ("..\\..\\x", "x"),
        ("a/b\\c", "abc"),
        ("/etc/passwd", "etcpasswd"),
        ("C:\\Windows\\System32", "CWindowsSystem32"),
        ("\\\\server\\share", "servershare"),
        ("name.jsonl", "namejsonl"),
        ("x:stream", "xstream"),
        ("tab\tnew\nline\x00nul", "tabnewlinenul"),
        ("séssion-ü", "sssion-"),
    ],
)
def test_unsafe_characters_are_dropped_from_the_prefix(session_id: str, prefix: str) -> None:
    assert default_events_path(session_id, NOW) == _file(prefix, session_id)


@pytest.mark.parametrize("session_id", ["", "..", "../..", "/", "\\", "...", "é", "\ud800"])
def test_empty_prefix_falls_back_to_session(session_id: str) -> None:
    assert default_events_path(session_id, NOW) == _file("session", session_id)


def test_fallback_files_are_deterministic_and_distinct() -> None:
    assert default_events_path("../", NOW) == default_events_path("../", NOW)
    assert default_events_path("../", NOW) != default_events_path("/..", NOW)


def test_very_long_id_keeps_a_64_character_prefix() -> None:
    session_id = "a" * 10_000
    assert default_events_path(session_id, NOW) == _file("a" * 64, session_id)


# --------------------------------------------------------------------------- uniqueness (O3)


def test_ids_that_sanitise_alike_get_different_files() -> None:
    slashed, plain = default_events_path("a/b", NOW), default_events_path("ab", NOW)
    assert slashed != plain
    # Both stay readable: the same sanitised prefix, different digests.
    assert slashed.name.startswith("ab-")
    assert plain.name.startswith("ab-")


def test_long_ids_sharing_a_64_character_prefix_get_different_files() -> None:
    first = default_events_path("x" * 64 + "-first", NOW)
    second = default_events_path("x" * 64 + "-second", NOW)
    assert first != second
    assert first.name.startswith("x" * 64 + "-")
    assert second.name.startswith("x" * 64 + "-")


@given(st.text(), st.text())
def test_distinct_session_ids_get_distinct_files(first: str, second: str) -> None:
    assume(first != second)
    # 48 bits of digest: a collision here would be a ~2**-48 event, not a flaky failure.
    assert default_events_path(first, NOW) != default_events_path(second, NOW)


# --------------------------------------------------------------------------- device names


@pytest.mark.parametrize("session_id", ["NUL", "con", "Aux", "prn", "COM1", "lpt9", "com0", "N/UL"])
def test_windows_device_name_prefixes_are_replaced(session_id: str) -> None:
    assert default_events_path(session_id, NOW) == _file("session", session_id)


def test_names_that_only_resemble_device_names_are_kept() -> None:
    assert default_events_path("CONSOLE", NOW) == _file("CONSOLE", "CONSOLE")
    assert default_events_path("COM10", NOW) == _file("COM10", "COM10")


def test_date_comes_from_now() -> None:
    path = default_events_path("s", datetime(2027, 1, 2, tzinfo=UTC))
    assert path.parent == EVENTS_DIR / "2027-01-02"


@given(st.text())
def test_any_session_id_yields_a_safe_file_inside_the_day_dir(session_id: str) -> None:
    path = default_events_path(session_id, NOW)
    assert path.parent == DAY_DIR
    assert path.suffix == ".jsonl"
    assert SAFE_STEM.fullmatch(path.stem)
    prefix = path.stem.rsplit("-", 1)[0]
    assert prefix.upper() not in {"CON", "PRN", "AUX", "NUL"}
    # Collapsing any ".." lexically must not move the file out of the day directory.
    assert Path(os.path.normpath(path)) == DAY_DIR / path.name
