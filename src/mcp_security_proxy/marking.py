"""Content marking ("spotlighting") of untrusted tool results (ADR-0007).

Every text item of an allowed tool result, and every embedded text resource (an item of kind
``resource`` that carries text), is wrapped between an opening and a closing marker line that
carry a per-session random boundary token, so the agent can tell where untrusted tool output
starts and ends::

    [untrusted tool output | server=<server_id> | tool=<tool_name> | boundary=<token>]
    <original text>
    [end untrusted tool output | boundary=<token>]

Tool output that contains the session token could forge the closing marker. If any marked item
of a result contains it, every marked item of that result is replaced by a fixed notice, itself
wrapped in the markers: forging the boundary can only remove content, never escape the marking.

``would_withhold`` is that single collision check; the transport calls it on the exact result it
will send, so the event's ``result.marking_collision_withheld`` code matches what happened.

Images, audio, blob resources (``resource`` items without text) and links pass unchanged, and
``structured`` content is left untouched: the transport turns structured output into a text item
before marking (ADR-0006 section 5, P2-08 finding F1). Marking is a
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

# Replacement for every marked item of a result in which any marked item contained the boundary.
WITHHELD_TEXT = (
    "[untrusted tool output withheld: it contained this session's content-marking boundary]"
)


def _is_marked(item: ContentItem) -> bool:
    """Whether ``item`` is wrapped and takes part in the collision check (ADR-0007 scope).

    Every ``text`` item is marked, even one whose ``text`` is ``None``, so no text item reaches
    the agent unwrapped. A ``resource`` item is marked only if it carries text (an embedded text
    resource); a blob resource has ``text=None`` and passes unchanged.
    """
    return item.kind == "text" or (item.kind == "resource" and item.text is not None)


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

    def would_withhold(self, result: ToolResult) -> bool:
        """Whether ``__call__`` would withhold ``result``'s marked items (ADR-0007).

        True if any item that gets marked (a ``text`` item, or a ``resource`` item with text)
        contains this session's boundary. This is the only collision check: ``__call__`` uses it.
        """
        return any(self._boundary in (item.text or "") for item in result.items if _is_marked(item))

    def __call__(self, result: ToolResult, *, server_id: str, tool_name: str) -> ToolResult:
        """Return the marked copy of ``result``.

        Only ``text`` items and ``resource`` items that carry text change (their ``kind``,
        ``uri`` and ``mime_type`` are kept); every other item, ``structured``, ``is_error`` and
        ``call_id`` are preserved, and items keep their positions. A result without such items
        is returned unchanged. A text item whose ``text`` is ``None`` is marked as empty text,
        so no text item ever reaches the agent unwrapped. Raises ``ValueError`` only for an
        invalid ``server_id`` or ``tool_name``; never for a valid ``ToolResult``.
        """
        opening = self.opening_line(server_id=server_id, tool_name=tool_name)
        if not any(_is_marked(item) for item in result.items):
            return result
        collision = self.would_withhold(result)

        def mark(item: ContentItem) -> ContentItem:
            if not _is_marked(item):
                return item
            body = WITHHELD_TEXT if collision else (item.text or "")
            return item.model_copy(update={"text": f"{opening}\n{body}\n{self._closing}"})

        return result.model_copy(update={"items": tuple(mark(item) for item in result.items)})


def new_marker() -> SpotlightMarker:
    """Create a marker with a fresh random session boundary (``secrets.token_hex(8)``)."""
    return SpotlightMarker(secrets.token_hex(8))
