"""Reviewed tool descriptions (ADR-0026 sections 1 and 4).

The owner releases one exact descriptor fingerprint per (server, tool). Only a descriptor whose
current fingerprint equals the released one is reviewed; any change loses the review. The store
lives next to the pin store and fails closed: callers treat an unreadable store as "nothing is
reviewed".
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Literal

import platformdirs
from pydantic import BaseModel, ConfigDict, Field

from mcp_security_proxy.core import ToolDescriptor
from mcp_security_proxy.policy.pinning import _unique_keys, write_json_atomically

_Key = Annotated[str, Field(min_length=1)]
Fingerprint = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]


class ReviewStoreError(ValueError):
    """The review store cannot be safely read or written; callers must fail closed."""


class _Model(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class _Review(_Model):
    fingerprint: Fingerprint
    reviewed_at: str


class _Pending(_Model):
    """An unreviewed descriptor as the proxy last saw it; its text is untrusted."""

    fingerprint: Fingerprint
    seen_at: str
    descriptor: dict[str, object]


class _Document(_Model):
    version: Literal[1]
    reviewed: dict[_Key, dict[_Key, _Review]]
    pending: dict[_Key, dict[_Key, _Pending]] = {}


class PendingTool(_Model):
    """A tool waiting for review: its fingerprint and full (untrusted) descriptor."""

    fingerprint: str
    seen_at: str
    descriptor: ToolDescriptor


class JsonReviewStore:
    """Reviewed fingerprints, keyed like the pin store: server, tool, full fingerprint."""

    def __init__(self, path: Path | None = None) -> None:
        self.path = (
            path
            if path is not None
            else platformdirs.user_state_path("mcp-security-proxy", appauthor=False)
            / "reviewed.json"
        )

    def _read(self) -> _Document:
        try:
            text = self.path.read_text(encoding="utf-8")
        except FileNotFoundError:
            return _Document(version=1, reviewed={})
        except (OSError, UnicodeError):
            raise ReviewStoreError(f"Cannot read review store: {self.path}") from None
        try:
            return _Document.model_validate(json.loads(text, object_pairs_hook=_unique_keys))
        except (ValueError, RecursionError):
            raise ReviewStoreError(f"Invalid review store: {self.path}") from None

    def is_reviewed(self, descriptor: ToolDescriptor) -> bool:
        """True only for the exact released fingerprint. Raises ``ReviewStoreError``."""
        entry = self._read().reviewed.get(descriptor.server_id, {}).get(descriptor.name)
        return entry is not None and entry.fingerprint == descriptor.fingerprint()

    def note_pending(self, descriptor: ToolDescriptor) -> None:
        """Record an unreviewed descriptor for ``tools review``; writes on a new fingerprint."""
        fingerprint = descriptor.fingerprint()
        document = self._read()
        tools = document.pending.setdefault(descriptor.server_id, {})
        current = tools.get(descriptor.name)
        if current is not None and current.fingerprint == fingerprint:
            return
        tools[descriptor.name] = _Pending(
            fingerprint=fingerprint,
            seen_at=datetime.now(UTC).isoformat(),
            descriptor=descriptor.model_dump(mode="json"),
        )
        self._write(document)

    def pending(self) -> tuple[PendingTool, ...]:
        """Tools seen unreviewed whose recorded fingerprint is still not reviewed."""
        document = self._read()
        result: list[PendingTool] = []
        for server_id, tools in sorted(document.pending.items()):
            for name, entry in sorted(tools.items()):
                released = document.reviewed.get(server_id, {}).get(name)
                if released is not None and released.fingerprint == entry.fingerprint:
                    continue
                try:
                    descriptor = ToolDescriptor.model_validate(entry.descriptor)
                except ValueError:
                    raise ReviewStoreError(f"Invalid review store: {self.path}") from None
                if (descriptor.server_id, descriptor.name) != (server_id, name) or (
                    descriptor.fingerprint() != entry.fingerprint
                ):
                    raise ReviewStoreError(f"Invalid review store: {self.path}")
                result.append(
                    PendingTool(
                        fingerprint=entry.fingerprint, seen_at=entry.seen_at, descriptor=descriptor
                    )
                )
        return tuple(result)

    def release(self, fingerprint: str) -> PendingTool:
        """Release the pending tool with exactly this fingerprint; no bulk release.

        Raises ``ReviewStoreError`` when no pending tool has the fingerprint, so the owner can
        only release text the proxy recorded and the CLI showed.
        """
        matches = [tool for tool in self.pending() if tool.fingerprint == fingerprint]
        if len(matches) != 1:
            raise ReviewStoreError("No single tool waiting for review has this fingerprint")
        tool = matches[0]
        self.release_fingerprint(tool.descriptor.server_id, tool.descriptor.name, fingerprint)
        return tool

    def release_fingerprint(self, server_id: str, tool_name: str, fingerprint: str) -> None:
        """Record a review of one exact fingerprint, replacing an older one.

        Module API for harnesses that pre-populate reviews without the interactive CLI.
        """
        entry = _Review(fingerprint=fingerprint, reviewed_at=datetime.now(UTC).isoformat())
        document = self._read()
        document.reviewed.setdefault(server_id, {})[tool_name] = entry
        self._write(document)

    def _write(self, document: _Document) -> None:
        try:
            write_json_atomically(self.path, document.model_dump(mode="json"))
        except (OSError, ValueError):
            raise ReviewStoreError(f"Cannot write review store: {self.path}") from None


def review_store_beside(pin_path: Path) -> JsonReviewStore:
    """The review store that belongs to the pin store at ``pin_path`` (same directory)."""
    return JsonReviewStore(pin_path.parent / "reviewed.json")
