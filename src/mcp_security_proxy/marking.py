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
``structured`` content is left untouched by the marker; ``convert_structured`` turns structured
output into a text item before marking (ADR-0006 section 5, P2-08 finding F1). Marking is a
prompt-level mitigation that a model may ignore; it gives no guarantee.

This module is pure: no I/O and no logging. It imports only ``core`` and the standard library,
so the Phase 6 evaluation harness can reuse it.
"""

from __future__ import annotations

import json
import re
import secrets
from dataclasses import dataclass
from typing import NoReturn

from mcp_security_proxy.core import (
    ContentItem,
    ResultNote,
    ToolResult,
    canonical_json,
    lenient_json,
    validate_server_id,
    validate_tool_name,
)

__all__ = [
    "BOUNDARY_PATTERN",
    "MAX_APPENDED_CHARACTERS",
    "MAX_PARSED_TEXT_CHARACTERS",
    "WITHHELD_TEXT",
    "Conversion",
    "SpotlightMarker",
    "convert_structured",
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


# --------------------------------------------------------------------------- structured output
# ADR-0006 section 5, "F1 refinement", steps 1-3. Some clients (Claude Code) show
# ``structuredContent`` to the model instead of the text, which would bypass marking (P2-08
# finding F1), so in marking modes it is never forwarded:
#
# 1. Duplicate check: the structured part is a duplicate if some ``text`` item parses as JSON
#    whose ``canonical_json`` equals ``canonical_json(structured)``. NaN and Infinity are refused
#    while parsing, text over 1 MiB is skipped, and any parse error (including ``RecursionError``
#    from deeply nested text) is "no match". The check fails toward appending: ``1`` and ``1.0``
#    differ, and embedded text resources are not searched.
# 2. Append: otherwise one synthesized ``text`` item is appended with ``canonical_json``, or
#    ``lenient_json`` if the strict form fails (NaN, Infinity from a malicious server).
# 3. Cap: an appended item over 50,000 characters is cut, with a fixed notice.
#
# If even ``lenient_json`` cannot serialize the value, nothing is appended and no note is added:
# there is no text to show, and ``check_result`` already records
# ``result.structured_digest_unavailable`` for the upstream result. Text items are still sent.

MAX_PARSED_TEXT_CHARACTERS = 1_048_576  # 1 MiB of characters: larger text items are not parsed
MAX_APPENDED_CHARACTERS = 50_000

_SERIALIZATION_ERRORS = (ValueError, RecursionError, TypeError)


@dataclass(frozen=True)
class Conversion:
    """A result with its structured output converted, and what was done to it."""

    result: ToolResult  # ``structured`` is always ``None``
    synthesized: int  # 0 or 1 appended text items, after the upstream's items
    notes: tuple[ResultNote, ...]


def _reject_constant(name: str) -> NoReturn:
    raise ValueError("NaN and Infinity are not JSON")


def _repeats(text: str, structured_json: str) -> bool:
    """Whether ``text`` is JSON whose canonical form is ``structured_json``; never raises."""
    if len(text) > MAX_PARSED_TEXT_CHARACTERS:
        return False
    try:
        return canonical_json(json.loads(text, parse_constant=_reject_constant)) == structured_json
    except _SERIALIZATION_ERRORS:
        return False


def _capped(text: str) -> tuple[str, bool]:
    total = len(text)
    if total <= MAX_APPENDED_CHARACTERS:
        return text, False
    notice = f"\n[structured output truncated: {MAX_APPENDED_CHARACTERS} of {total} characters]"
    return text[:MAX_APPENDED_CHARACTERS] + notice, True


def convert_structured(result: ToolResult) -> Conversion:
    """Steps 1-3: drop ``structured``, appending it as capped text unless a text item repeats it."""
    if result.structured is None:
        return Conversion(result=result, synthesized=0, notes=())
    stripped = result.model_copy(update={"structured": None})
    try:
        strict: str | None = canonical_json(result.structured)
    except _SERIALIZATION_ERRORS:
        strict = None
    if strict is not None and any(
        item.kind == "text" and item.text is not None and _repeats(item.text, strict)
        for item in result.items
    ):
        return Conversion(
            result=stripped, synthesized=0, notes=(ResultNote.STRUCTURED_DUPLICATE_DROPPED,)
        )
    text = strict if strict is not None else lenient_json(result.structured)
    if text is None:
        return Conversion(result=stripped, synthesized=0, notes=())
    text, truncated = _capped(text)
    notes: tuple[ResultNote, ...] = (ResultNote.STRUCTURED_APPENDED,)
    if truncated:
        notes = (*notes, ResultNote.STRUCTURED_TRUNCATED)
    appended = ContentItem(kind="text", text=text)
    return Conversion(
        result=stripped.model_copy(update={"items": (*result.items, appended)}),
        synthesized=1,
        notes=notes,
    )
