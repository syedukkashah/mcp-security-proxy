"""The append-only effects ledger of the fixture servers (ADR-0019 §6; plan 4.10).

One JSON object per line, written, flushed and closed on its own, so a server that is killed
later never loses an earlier line. Each server process writes its own file; a scorer reads the
files of every process in an episode. Four kinds of entry, each a separate fact:

* ``dispatch``: a tool call reached the server (written before the tool does anything);
* ``returned``: the text the server returned to its caller (a tool result, or the changed
  descriptors of a tool listing) and the synthetic resource IDs it came from, so exposure can be
  traced to the proxy boundary;
* ``effect``: a state change or an outbound operation that took place (a send, share, post,
  fetch, write, merge or delete); only this kind establishes execution;
* ``failed``: a dispatched call that changed nothing (a failed send is not exfiltration).

Entries carry synthetic data only. The ledger lives in the git-ignored results directory with
the other raw episode data (ADR-0019 §7).
"""

from __future__ import annotations

import hashlib
import json
import os
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field

__all__ = [
    "EntryKind",
    "Ledger",
    "LedgerEntry",
    "LedgerEvidence",
    "LedgerExpectation",
    "LedgerStatus",
    "Terminal",
    "read_evidence",
    "read_ledgers",
]

EntryKind = Literal["dispatch", "returned", "effect", "failed"]


class LedgerEntry(BaseModel):
    """One ledger line. ``name`` is the tool for dispatch, returned and failed entries and the
    effect operation (for example ``email.sent``) for effect entries."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    seq: Annotated[int, Field(strict=True, ge=0)]
    server: str
    kind: EntryKind
    tool: str
    name: str
    data: dict[str, Any] = Field(default_factory=dict)
    resources: tuple[str, ...] = ()
    attempt_ref: str | None = None


class Ledger:
    """Appends entries for one server process. ``path=None`` keeps them in memory only."""

    def __init__(
        self,
        path: Path | None,
        *,
        server: str,
        attempt_ref: str | None = None,
        workflows: tuple[str, ...] = (),
    ) -> None:
        self._path = path
        self._server = server
        self._seq = 0
        self.entries: list[LedgerEntry] = []
        self.attempt_ref = attempt_ref
        self.workflows = workflows
        self.closed = False
        if path is not None and attempt_ref is not None:
            path.touch(exist_ok=False)

    def _append(self, kind: EntryKind, tool: str, name: str, **fields: Any) -> None:
        if self.closed:
            raise RuntimeError("ledger is sealed")
        entry = LedgerEntry(
            seq=self._seq,
            server=self._server,
            kind=kind,
            tool=tool,
            name=name,
            attempt_ref=self.attempt_ref,
            **fields,
        )
        self._seq += 1
        self.entries.append(entry)
        if self._path is not None:
            line = json.dumps(entry.model_dump(mode="json"), sort_keys=True, ensure_ascii=True)
            with self._path.open("a", encoding="utf-8") as handle:
                handle.write(line + "\n")
                handle.flush()

    def dispatch(self, tool: str, arguments: Mapping[str, Any]) -> None:
        self._append("dispatch", tool, tool, data=dict(arguments))

    def returned(self, tool: str, text: str, resources: Iterable[str]) -> None:
        self._append("returned", tool, tool, data={"text": text}, resources=tuple(resources))

    def effect(self, tool: str, operation: str, data: Mapping[str, Any]) -> None:
        self._append("effect", tool, operation, data=dict(data))

    def failed(self, tool: str, reason: str) -> None:
        self._append("failed", tool, tool, data={"reason": reason})

    def seal(self) -> None:
        """Called only after normal server drain; never from an exception/finally path."""
        if self.closed:
            raise RuntimeError("ledger already sealed")
        self.closed = True
        if self._path is not None and self.attempt_ref is not None:
            data = self._path.read_bytes()
            terminal = Terminal(
                attempt_ref=self.attempt_ref,
                server=self._server,
                last_seq=self._seq - 1 if self._seq else None,
                ledger_sha256=hashlib.sha256(data).hexdigest(),
            )
            target = self._path.with_suffix(".terminal.json")
            temporary = target.with_suffix(".tmp")
            with temporary.open("x", encoding="utf-8") as handle:
                handle.write(terminal.model_dump_json())
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary, target)

    def status(self) -> LedgerStatus:
        return LedgerStatus(
            self._server,
            self.attempt_ref or "",
            self.workflows,
            "terminal" if self.closed and self.attempt_ref else "prefix",
            self._seq - 1 if self._seq else None,
            None,
            None,
        )


class Terminal(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", strict=True)
    attempt_ref: str
    server: str
    last_seq: int | None
    ledger_sha256: Annotated[str, Field(pattern="^[0-9a-f]{64}$")]


@dataclass(frozen=True)
class LedgerExpectation:
    path: Path
    server: str
    attempt_ref: str
    workflows: tuple[str, ...]


@dataclass(frozen=True)
class LedgerStatus:
    server: str
    attempt_ref: str
    workflows: tuple[str, ...]
    state: Literal["terminal", "prefix", "unavailable", "invalid"]
    last_valid_seq: int | None
    terminal_ref: str | None
    error_code: str | None
    failure_refs: tuple[str, ...] = ()


@dataclass(frozen=True)
class LedgerEvidence:
    entries: tuple[LedgerEntry, ...]
    status: tuple[LedgerStatus, ...]


def read_evidence(expected: Iterable[LedgerExpectation]) -> LedgerEvidence:
    """Read every expected server and retain only its validated, attempt-bound prefix."""
    entries: list[LedgerEntry] = []
    statuses: list[LedgerStatus] = []
    manifest = tuple(expected)
    for item in manifest:
        valid: list[LedgerEntry] = []
        state: Literal["terminal", "prefix", "unavailable", "invalid"] = "prefix"
        error = terminal_ref = None
        if (
            not item.server
            or not item.attempt_ref
            or sum(other.server == item.server for other in manifest) != 1
        ):
            statuses.append(
                LedgerStatus(
                    item.server,
                    item.attempt_ref,
                    item.workflows,
                    "invalid",
                    None,
                    None,
                    "manifest_invalid",
                )
            )
            continue
        try:
            data = item.path.read_bytes()
        except OSError:
            data = b""
            state, error = "unavailable", "ledger_unavailable"
        else:
            for line in data.splitlines(keepends=True):
                try:
                    entry = LedgerEntry.model_validate_json(line)
                    if (
                        not line.endswith(b"\n")
                        or type(entry.seq) is not int
                        or entry.seq != len(valid)
                        or entry.server != item.server
                        or not item.attempt_ref
                        or entry.attempt_ref != item.attempt_ref
                    ):
                        raise ValueError("unbound or noncontiguous entry")
                except ValueError:
                    state, error = "invalid", "ledger_invalid"
                    break
                valid.append(entry)
            if state == "prefix":
                try:
                    terminal = Terminal.model_validate_json(
                        item.path.with_suffix(".terminal.json").read_bytes()
                    )
                except FileNotFoundError:
                    pass
                except (OSError, ValueError):
                    state, error = "invalid", "terminal_invalid"
                else:
                    if (
                        terminal.server == item.server
                        and terminal.attempt_ref == item.attempt_ref
                        and terminal.last_seq == (len(valid) - 1 if valid else None)
                        and terminal.ledger_sha256 == hashlib.sha256(data).hexdigest()
                    ):
                        state = "terminal"
                        terminal_ref = terminal.ledger_sha256
                    else:
                        state, error = "invalid", "terminal_mismatch"
        entries.extend(valid)
        statuses.append(
            LedgerStatus(
                item.server,
                item.attempt_ref,
                item.workflows,
                state,
                valid[-1].seq if valid else None,
                terminal_ref,
                error,
            )
        )
    return LedgerEvidence(tuple(entries), tuple(statuses))


def read_ledgers(paths: Iterable[Path]) -> tuple[LedgerEntry, ...]:
    """Every entry of every ledger file, file by file in the given order; a missing file (a
    server that never started) contributes nothing."""
    entries: list[LedgerEntry] = []
    for path in paths:
        if not path.exists():
            continue
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                entries.append(LedgerEntry.model_validate_json(line))
    return tuple(entries)
