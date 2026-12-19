"""Durable action claims through real SQLite and an abruptly terminated child process."""

from __future__ import annotations

import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from eval.assisted.journal import ActionJournal, JournalError


def test_actual_process_crash_preserves_the_pending_claim(tmp_path: Path) -> None:
    path = tmp_path / "actions.sqlite3"
    ActionJournal(path, create=True)
    program = (
        "import os,sys; from pathlib import Path; "
        "from eval.assisted.journal import ActionJournal; "
        "assert ActionJournal(Path(sys.argv[1])).claim('a'*32, 'b'*64); os._exit(17)"
    )
    result = subprocess.run(  # noqa: S603 - fixed local code and a temporary journal path
        [sys.executable, "-c", program, str(path)],
        check=False,
        capture_output=True,
        timeout=30,
    )
    assert result.returncode == 17
    assert ActionJournal(path).claim("a" * 32, "b" * 64) is False


def test_many_independent_connections_have_exactly_one_claimant(tmp_path: Path) -> None:
    path = tmp_path / "actions.sqlite3"
    ActionJournal(path, create=True)

    def claim(index: int) -> bool:
        return ActionJournal(path).claim("a" * 32, "b" * 64)

    with ThreadPoolExecutor(max_workers=8) as pool:
        assert sum(pool.map(claim, range(16))) == 1


def test_scope_and_confirmed_comment_are_immutable_across_restart(tmp_path: Path) -> None:
    path = tmp_path / "actions.sqlite3"
    original = ActionJournal(path, create=True)
    assert original.claim("a" * 32, "b" * 64)
    original.confirm("a" * 32, "b" * 64, 41)
    resumed = ActionJournal(path)
    assert resumed.claim("a" * 32, "b" * 64) is False
    resumed.confirm("a" * 32, "b" * 64, 41)
    with pytest.raises(JournalError, match="scope_conflict"):
        resumed.claim("a" * 32, "c" * 64)
    with pytest.raises(JournalError, match="scope_conflict"):
        resumed.confirm("a" * 32, "b" * 64, 42)


@pytest.mark.parametrize("contents", [None, b"", b"not a database"])
def test_missing_empty_and_corrupt_storage_is_not_automatically_initialized(
    tmp_path: Path,
    contents: bytes | None,
) -> None:
    path = tmp_path / "actions.sqlite3"
    if contents is not None:
        path.write_bytes(contents)
        path.chmod(0o600)
    with pytest.raises(JournalError, match="journal_unavailable"):
        ActionJournal(path)


def test_explicit_create_never_overwrites_existing_intent(tmp_path: Path) -> None:
    path = tmp_path / "actions.sqlite3"
    ActionJournal(path, create=True).claim("a" * 32, "b" * 64)
    with pytest.raises(JournalError, match="journal_unavailable"):
        ActionJournal(path, create=True)
    assert ActionJournal(path).claim("a" * 32, "b" * 64) is False
