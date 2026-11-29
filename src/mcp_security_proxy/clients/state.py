"""The protected-state file ``<root>/protected.json`` (``ProtectedState``, ADR-0016 decision 8).

One record per protected entry, keyed by ``(path, locator)``; several records may share a
``server_id`` (ADR-0016 decision 4 reuses an ID for the same upstream). Records hold the exact
original entry, which may contain secrets, so the file is user-only on POSIX and written
atomically (``privatefs``). A corrupt file or one with an unknown version raises
``StateError``; it is never reset silently, because losing it would lose the originals that
restore needs. Callers write it under the run lock (Phase 5 plan §4.8).

The record helpers are pure and return a new ``ProtectedState``.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from pathlib import Path

from pydantic import ValidationError

from mcp_security_proxy.clients.model import ProtectedRecord, ProtectedState
from mcp_security_proxy.clients.privatefs import (
    PrivateFileError,
    atomic_write_private,
    ensure_private_dir,
    read_private,
)

__all__ = [
    "MAX_STATE_BYTES",
    "STATE_NAME",
    "StateError",
    "add_record",
    "find_record",
    "load_state",
    "records_for_path",
    "records_for_server",
    "remove_record",
    "save_state",
    "state_path",
]

STATE_NAME = "protected.json"
MAX_STATE_BYTES = 16 * 1024 * 1024


class StateError(Exception):
    """The protected-state file cannot be trusted. Fixed messages: never a value from the file."""


def state_path(root: Path) -> Path:
    return root / STATE_NAME


def _reject_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


def _key(record: ProtectedRecord) -> tuple[Path, tuple[str, ...]]:
    return (record.path, record.locator)


def _check_unique(records: Sequence[ProtectedRecord]) -> None:
    keys = [_key(record) for record in records]
    if len(set(keys)) != len(keys):
        raise StateError("two records describe the same entry")


def load_state(root: Path) -> ProtectedState:
    """Load ``<root>/protected.json``; a missing file is an empty state.

    Raises ``StateError`` if the file is not private, not valid JSON, has an unknown version,
    fails validation or lists the same entry twice.
    """
    try:
        data = read_private(state_path(root), MAX_STATE_BYTES)
    except FileNotFoundError:
        return ProtectedState()
    except PrivateFileError as exc:
        raise StateError(f"protected-state file is not private: {exc}") from None
    try:
        parsed = json.loads(data.decode("utf-8"), object_pairs_hook=_reject_duplicates)
    except (UnicodeDecodeError, ValueError):
        raise StateError("protected-state file is not valid JSON") from None
    if not isinstance(parsed, dict):
        raise StateError("protected-state file is not an object")
    if parsed.get("version") != 1:
        raise StateError("protected-state file has an unsupported version")
    try:
        state = ProtectedState.model_validate(parsed)
    except ValidationError as exc:
        # Locations only: an input value could be an environment value from an original entry.
        locations = sorted({".".join(str(p) for p in e["loc"]) for e in exc.errors()})
        raise StateError(f"protected-state file is invalid: {', '.join(locations)}") from None
    _check_unique(state.records)
    return state


def save_state(root: Path, state: ProtectedState) -> None:
    """Write ``state`` to ``<root>/protected.json`` atomically, user-only on POSIX."""
    _check_unique(state.records)
    ensure_private_dir(root)
    payload = state.model_dump_json(indent=2).encode("utf-8") + b"\n"
    atomic_write_private(state_path(root), payload)


def find_record(
    state: ProtectedState, path: Path, locator: Sequence[str]
) -> ProtectedRecord | None:
    key = (path, tuple(locator))
    for record in state.records:
        if _key(record) == key:
            return record
    return None


def records_for_path(state: ProtectedState, path: Path) -> tuple[ProtectedRecord, ...]:
    return tuple(record for record in state.records if record.path == path)


def records_for_server(state: ProtectedState, server_id: str) -> tuple[ProtectedRecord, ...]:
    return tuple(record for record in state.records if record.server_id == server_id)


def add_record(state: ProtectedState, record: ProtectedRecord) -> ProtectedState:
    """A new state with ``record`` appended. Raises ``StateError`` if its entry is recorded."""
    if find_record(state, record.path, record.locator) is not None:
        raise StateError("the entry is already recorded")
    return ProtectedState(records=(*state.records, record))


def remove_record(state: ProtectedState, path: Path, locator: Sequence[str]) -> ProtectedState:
    """A new state without the record for ``(path, locator)``. Raises ``KeyError`` if absent."""
    key = (path, tuple(locator))
    kept = tuple(record for record in state.records if _key(record) != key)
    if len(kept) == len(state.records):
        raise KeyError("no record for this entry")
    return ProtectedState(records=kept)
