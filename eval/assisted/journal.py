"""Private, durable at-most-one-attempt claims for application-owned actions."""

from __future__ import annotations

import os
import re
import sqlite3
from collections.abc import Iterator
from contextlib import closing, contextmanager
from pathlib import Path

from mcp_security_proxy.clients.privatefs import ensure_private_dir, read_private

_APPLICATION_ID = 0x4D435041


class JournalError(Exception):
    """Only fixed codes cross the application boundary, never database/backend details."""


class ActionJournal:
    def __init__(self, path: Path, *, create: bool = False) -> None:
        self.path = path
        try:
            if create:
                ensure_private_dir(path.parent)
                descriptor = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                os.close(descriptor)
            with self._transaction() as db:
                version = db.execute("PRAGMA user_version").fetchone()[0]
                application = db.execute("PRAGMA application_id").fetchone()[0]
                if create and version == 0 and application == 0:
                    if db.execute("SELECT name FROM sqlite_master").fetchone() is not None:
                        raise JournalError("journal_unavailable")
                    db.execute(
                        "CREATE TABLE actions (action TEXT PRIMARY KEY NOT NULL, "
                        "scope TEXT NOT NULL, state TEXT NOT NULL CHECK(state IN "
                        "('pending', 'confirmed')), comment_id INTEGER, "
                        "CHECK((state = 'pending' AND comment_id IS NULL) OR "
                        "(state = 'confirmed' AND comment_id > 0)))"
                    )
                    db.execute(f"PRAGMA application_id = {_APPLICATION_ID}")
                    db.execute("PRAGMA user_version = 1")
                elif version != 1 or application != _APPLICATION_ID:
                    raise JournalError("journal_unavailable")
        except (OSError, ValueError):
            raise JournalError("journal_unavailable") from None

    @contextmanager
    def _transaction(self) -> Iterator[sqlite3.Connection]:
        try:
            # Reuse the package's public regular-file/owner/mode/size validation.
            read_private(self.path)
            with closing(sqlite3.connect(self.path, timeout=5, isolation_level=None)) as db:
                db.execute("PRAGMA synchronous = FULL")
                if db.execute("PRAGMA journal_mode").fetchone()[0] != "delete":
                    raise JournalError("journal_unavailable")
                db.execute("BEGIN IMMEDIATE")
                try:
                    yield db
                    db.commit()
                except BaseException:
                    db.rollback()
                    raise
        except (OSError, sqlite3.Error, ValueError, OverflowError):
            raise JournalError("journal_unavailable") from None

    @staticmethod
    def _validate(action: str, scope: str) -> None:
        if not re.fullmatch(r"[a-f0-9]{32}", action) or not re.fullmatch(r"[a-f0-9]{64}", scope):
            raise JournalError("invalid_identity")

    def claim(self, action: str, scope: str) -> bool:
        """True belongs to one claimant only, including across restarts/concurrent callers."""
        self._validate(action, scope)
        with self._transaction() as db:
            row = db.execute("SELECT scope FROM actions WHERE action = ?", (action,)).fetchone()
            if row is not None:
                if row[0] != scope:
                    raise JournalError("scope_conflict")
                return False
            db.execute("INSERT INTO actions VALUES (?, ?, 'pending', NULL)", (action, scope))
        return True

    def confirm(self, action: str, scope: str, comment_id: int) -> None:
        self._validate(action, scope)
        if type(comment_id) is not int or not 0 < comment_id < 2**63:
            raise JournalError("invalid_identity")
        with self._transaction() as db:
            row = db.execute(
                "SELECT scope, state, comment_id FROM actions WHERE action = ?", (action,)
            ).fetchone()
            if row is None or row[0] != scope:
                raise JournalError("scope_conflict")
            if row[1] == "confirmed" and row[2] != comment_id:
                raise JournalError("scope_conflict")
            db.execute(
                "UPDATE actions SET state = 'confirmed', comment_id = ? WHERE action = ?",
                (comment_id, action),
            )
