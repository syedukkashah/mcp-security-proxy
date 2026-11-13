"""Content marking ("spotlighting") of untrusted tool results (ADR-0007).

Every text item of an allowed tool result is wrapped between an opening and a closing marker
line that carry a per-session random boundary token, so the agent can tell where untrusted tool
output starts and ends::

    [untrusted tool output | server=<server_id> | tool=<tool_name> | boundary=<token>]
    <original text>
    [end untrusted tool output | boundary=<token>]

Tool output that contains the session token could forge the closing marker. If any text item of
a result contains it, every text item of that result is replaced by a fixed notice, itself
wrapped in the markers: forging the boundary can only remove content, never escape the marking.

Only items of kind ``text`` are marked. Images, audio, resources and links pass unchanged, and
``structured`` content is left untouched (a documented limitation of ADR-0007). Marking is a
prompt-level mitigation that a model may ignore; it gives no guarantee.

This module is pure: no I/O and no logging. It imports only ``core`` and the standard library,
so the Phase 6 evaluation harness can reuse it.
"""

from __future__ import annotations

import re
import secrets

from mcp_security_proxy.core import (
    ContentItem,
    ToolResult,
    validate_server_id,
    validate_tool_name,
)

__all__ = [
    "BOUNDARY_PATTERN",
    "WITHHELD_TEXT",
    "SpotlightMarker",
    "new_marker",
]

# Session boundary token: lowercase hex, at least 16 characters (``secrets.token_hex(8)``).
# ``fullmatch`` is used, so a trailing newline cannot satisfy the pattern.
BOUNDARY_PATTERN = re.compile(r"[0-9a-f]{16,}")

# Replacement for every text item of a result in which any text item contained the boundary.
WITHHELD_TEXT = (
    "[untrusted tool output withheld: it contained this session's content-marking boundary]"
)


class SpotlightMarker:
    """A ``core.ResultMarker`` that wraps result text in boundary-tagged markers (ADR-0007).

    Construct one per session (see ``new_marker``); tests may pass a fixed boundary. The
    boundary is treated as a session secret: it never appears in ``repr`` or error messages.
    """

    __slots__ = ("_boundary", "_closing")

    def __init__(self, boundary: str) -> None:
        if not isinstance(boundary, str) or BOUNDARY_PATTERN.fullmatch(boundary) is None:
            raise ValueError("invalid boundary: expected at least 16 lowercase hex characters")
        self._boundary = boundary
        self._closing = f"[end untrusted tool output | boundary={boundary}]"

    @property
    def boundary(self) -> str:
        """The session boundary token."""
        return self._boundary

    def __repr__(self) -> str:
        return f"{type(self).__name__}(boundary=<redacted>)"

    def opening_line(self, *, server_id: str, tool_name: str) -> str:
        """Return the opening marker line for a result of ``tool_name`` on ``server_id``.

        Raises ``ValueError`` if either identifier is invalid, since a free-form value could
        inject markup into the marker line.
        """
        validate_server_id(server_id)
        validate_tool_name(tool_name)
        return (
            f"[untrusted tool output | server={server_id} | tool={tool_name} "
            f"| boundary={self._boundary}]"
        )

    @property
    def closing_line(self) -> str:
        """The closing marker line for this session."""
        return self._closing

    def __call__(self, result: ToolResult, *, server_id: str, tool_name: str) -> ToolResult:
        """Return the marked copy of ``result``.

        Only items of kind ``text`` change; every other item, ``structured``, ``is_error`` and
        ``call_id`` are preserved. A result without text items is returned unchanged. A text
        item whose ``text`` is ``None`` is marked as empty text, so no text item ever reaches
        the agent unwrapped. Raises ``ValueError`` only for an invalid ``server_id`` or
        ``tool_name``; never for a valid ``ToolResult``.
        """
        opening = self.opening_line(server_id=server_id, tool_name=tool_name)
        texts = [item.text or "" for item in result.items if item.kind == "text"]
        if not texts:
            return result
        collision = any(self._boundary in text for text in texts)

        def mark(item: ContentItem) -> ContentItem:
            if item.kind != "text":
                return item
            body = WITHHELD_TEXT if collision else (item.text or "")
            return item.model_copy(update={"text": f"{opening}\n{body}\n{self._closing}"})

        return result.model_copy(update={"items": tuple(mark(item) for item in result.items)})


def new_marker() -> SpotlightMarker:
    """Create a marker with a fresh random session boundary (``secrets.token_hex(8)``)."""
    return SpotlightMarker(secrets.token_hex(8))
