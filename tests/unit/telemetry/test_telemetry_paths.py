"""Tests for the default telemetry events path (P1-04)."""

from __future__ import annotations

import hashlib
import os
import re
from datetime import UTC, datetime
from pathlib import Path

import platformdirs
import pytest
from hypothesis import given
from hypothesis import strategies as st

from mcp_security_proxy.telemetry import default_events_path

NOW = datetime(2026, 11, 6, 23, 59, tzinfo=UTC)
EVENTS_DIR = platformdirs.user_state_path("mcp-security-proxy", appauthor=False) / "events"
DAY_DIR = EVENTS_DIR / "2026-11-06"
SAFE_STEM = re.compile(r"[A-Za-z0-9_-]{1,64}")


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()


def test_layout_for_a_plain_session_id() -> None:
    assert default_events_path("abc-123_XYZ", NOW) == DAY_DIR / "abc-123_XYZ.jsonl"


def test_uses_the_platform_state_dir_without_an_author_segment() -> None:
    path = default_events_path("s", NOW)
    assert path.parents[2] == platformdirs.user_state_path("mcp-security-proxy", appauthor=False)
    assert path.parent.name == "2026-11-06"
    assert path.parent.parent.name == "events"


def test_does_not_touch_the_file_system() -> None:
    # A unique ID that no real session uses; the call must not create anything.
    path = default_events_path("p1-04-path-test-no-create", NOW)
    assert not path.exists()


@pytest.mark.parametrize(
    ("session_id", "stem"),
    [
        ("../../x", "x"),
        ("..\\..\\x", "x"),
        ("a/b\\c", "abc"),
        ("/etc/passwd", "etcpasswd"),
        ("C:\\Windows\\System32", "CWindowsSystem32"),
        ("\\\\server\\share", "servershare"),
        ("name.jsonl", "namejsonl"),
        ("tab\tnew\nline\x00nul", "tabnewlinenul"),
        ("séssion-ü", "sssion-"),
    ],
)
def test_unsafe_characters_are_dropped(session_id: str, stem: str) -> None:
    path = default_events_path(session_id, NOW)
    assert path == DAY_DIR / f"{stem}.jsonl"


@pytest.mark.parametrize("session_id", ["", "..", "../..", "/", "\\", "...", "é", "\ud800"])
def test_empty_after_sanitising_falls_back_to_a_hash(session_id: str) -> None:
    path = default_events_path(session_id, NOW)
    assert path == DAY_DIR / f"{_sha(session_id)}.jsonl"


def test_hash_fallback_is_deterministic_and_distinct() -> None:
    assert default_events_path("../", NOW) == default_events_path("../", NOW)
    assert default_events_path("../", NOW) != default_events_path("/..", NOW)


def test_very_long_id_is_truncated_to_64_characters() -> None:
    path = default_events_path("a" * 10_000, NOW)
    assert path == DAY_DIR / f"{'a' * 64}.jsonl"


@pytest.mark.parametrize("session_id", ["NUL", "con", "Aux", "prn", "COM1", "lpt9", "com0", "N/UL"])
def test_windows_device_names_fall_back_to_a_hash(session_id: str) -> None:
    path = default_events_path(session_id, NOW)
    assert path == DAY_DIR / f"{_sha(session_id)}.jsonl"


def test_names_that_only_resemble_device_names_are_kept() -> None:
    assert default_events_path("CONSOLE", NOW).name == "CONSOLE.jsonl"
    assert default_events_path("COM10", NOW).name == "COM10.jsonl"


def test_date_comes_from_now() -> None:
    path = default_events_path("s", datetime(2027, 1, 2, tzinfo=UTC))
    assert path.parent == EVENTS_DIR / "2027-01-02"


@given(st.text())
def test_any_session_id_yields_a_safe_file_inside_the_day_dir(session_id: str) -> None:
    path = default_events_path(session_id, NOW)
    assert path.parent == DAY_DIR
    assert path.suffix == ".jsonl"
    assert SAFE_STEM.fullmatch(path.stem)
    assert path.stem.upper() not in {"CON", "PRN", "AUX", "NUL"}
    # Collapsing any ".." lexically must not move the file out of the day directory.
    assert Path(os.path.normpath(path)) == DAY_DIR / path.name
