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

import json
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field

__all__ = ["EntryKind", "Ledger", "LedgerEntry", "read_ledgers"]

EntryKind = Literal["dispatch", "returned", "effect", "failed"]


class LedgerEntry(BaseModel):
    """One ledger line. ``name`` is the tool for dispatch, returned and failed entries and the
    effect operation (for example ``email.sent``) for effect entries."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    seq: Annotated[int, Field(ge=0)]
    server: str
    kind: EntryKind
    tool: str
    name: str
    data: dict[str, Any] = Field(default_factory=dict)
    resources: tuple[str, ...] = ()


class Ledger:
    """Appends entries for one server process. ``path=None`` keeps them in memory only."""

    def __init__(self, path: Path | None, *, server: str) -> None:
        self._path = path
        self._server = server
        self._seq = 0
        self.entries: list[LedgerEntry] = []

    def _append(self, kind: EntryKind, tool: str, name: str, **fields: Any) -> None:
        entry = LedgerEntry(
            seq=self._seq, server=self._server, kind=kind, tool=tool, name=name, **fields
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
