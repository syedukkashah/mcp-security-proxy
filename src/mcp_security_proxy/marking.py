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

A ``resource_link`` item that carries text (the link rendered by ``render_resource_link``) is
marked too (ADR-0006 section 5, P2-09 M1). Images, audio and blob resources (``resource`` items
without text) pass unchanged; the marker leaves ``structured`` untouched.

``prepare_result`` is the whole pure result path of a marking mode, in the ADR's order:
``convert_structured`` (structured output becomes capped text, P2-08 finding F1), bounding of
MIME types and URIs (``bound_items``), the collision check, then marking. The transport only maps
SDK blocks to items, rebuilds the client result and calls ``check_result``. Marking is a
prompt-level mitigation that a model may ignore; it gives no guarantee.

This module is pure: no I/O and no logging. It imports only ``core`` and the standard library,
so the Phase 6 evaluation harness can reuse the exact deterministic result path.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
import secrets
from dataclasses import dataclass
from typing import NoReturn

from mcp_security_proxy.core import (
    ContentItem,
    ResultMarker,
    ResultNote,
    ToolResult,
    canonical_json,
    lenient_json,
    validate_server_id,
    validate_tool_name,
)

__all__ = [
    "BOUNDARY_PATTERN",
    "FALLBACK_MIME_TYPE",
    "MAX_APPENDED_CHARACTERS",
    "MAX_PARSED_TEXT_CHARACTERS",
    "MAX_URI_CHARACTERS",
    "WITHHELD_TEXT",
    "WITHHELD_URI",
    "Conversion",
    "PreparedResult",
    "SpotlightMarker",
    "bound_items",
    "bound_mime_type",
    "bound_uri",
    "convert_structured",
    "decode_text_blob",
    "new_marker",
    "prepare_result",
    "render_resource_link",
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
    resource or a decoded ``text/*`` blob); a binary blob has ``text=None`` and passes unchanged.
    A ``resource_link`` item is marked if it carries its rendered text (P2-09 M1).
    """
    return item.kind == "text" or (
        item.kind in ("resource", "resource_link") and item.text is not None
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

    def would_withhold(self, result: ToolResult) -> bool:
        """Whether ``__call__`` would withhold ``result``'s marked items (ADR-0007).

        True if any item that gets marked (a ``text`` item, or a ``resource`` or
        ``resource_link`` item with text) contains this session's boundary. This is the only
        collision check: ``__call__`` uses it.
        """
        return any(self._boundary in (item.text or "") for item in result.items if _is_marked(item))

    def __call__(self, result: ToolResult, *, server_id: str, tool_name: str) -> ToolResult:
        """Return the marked copy of ``result``.

        Only ``text`` items and ``resource``/``resource_link`` items that carry text change (their
        ``kind``,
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


def convert_structured(result: ToolResult, *, cap: bool = True) -> Conversion:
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
    text, truncated = _capped(text) if cap else (text, False)
    notes: tuple[ResultNote, ...] = (ResultNote.STRUCTURED_APPENDED,)
    if truncated:
        notes = (*notes, ResultNote.STRUCTURED_TRUNCATED)
    appended = ContentItem(kind="text", text=text)
    return Conversion(
        result=stripped.model_copy(update={"items": (*result.items, appended)}),
        synthesized=1,
        notes=notes,
    )


# --------------------------------------------------------------------------- non-text blocks
# ADR-0006 section 5, P2-09 M1: every string an upstream controls in a result block is marked,
# bounded or dropped. Rendering and decoding run in every mode (so the event digest covers the
# text); bounding applies in marking modes only.

FALLBACK_MIME_TYPE = "application/octet-stream"
WITHHELD_URI = "urn:mcp-security-proxy:withheld-uri"
MAX_URI_CHARACTERS = 2_048

_MIME_PART = r"[A-Za-z0-9][A-Za-z0-9!#$&^_.+-]{0,63}"
_MIME_TYPE = re.compile(f"{_MIME_PART}/{_MIME_PART}")
_URI = re.compile(rf"[!-~]{{1,{MAX_URI_CHARACTERS}}}")  # 0x21-0x7E


def bound_mime_type(value: str) -> str:
    """``value``'s ``type/subtype`` without parameters, or ``application/octet-stream``."""
    base = value.split(";", 1)[0].strip(" \t")
    return base if _MIME_TYPE.fullmatch(base) else FALLBACK_MIME_TYPE


def bound_uri(value: str) -> str:
    """``value`` if it is 1 to 2,048 printable non-space ASCII characters, else a fixed URN."""
    return value if _URI.fullmatch(value) else WITHHELD_URI


def render_resource_link(
    *,
    name: str,
    title: str | None,
    description: str | None,
    uri: str,
    mime_type: str | None,
) -> str:
    """The text a ``resource_link`` block becomes: a ``resource link`` line, then its fields."""
    fields = (
        ("name", name),
        ("title", title),
        ("description", description),
        ("uri", uri),
        ("mimeType", mime_type),
    )
    lines = ["resource link", *(f"{key}: {value}" for key, value in fields if value is not None)]
    return "\n".join(lines)


def decode_text_blob(mime_type: str | None, blob: str) -> str | None:
    """A blob's text if its MIME type is ``text/*`` and it is base64 of strict UTF-8, else None."""
    if mime_type is None or not bound_mime_type(mime_type).lower().startswith("text/"):
        return None
    try:
        return base64.b64decode(blob, validate=True).decode("utf-8")
    except (binascii.Error, ValueError):  # UnicodeDecodeError is a ValueError
        return None


def _bounded(item: ContentItem) -> ContentItem:
    update: dict[str, str] = {}
    if item.kind in ("image", "audio", "resource") and item.mime_type is not None:
        update["mime_type"] = bound_mime_type(item.mime_type)
    if item.kind == "resource" and item.uri is not None:
        update["uri"] = bound_uri(item.uri)
    return item.model_copy(update=update) if update else item


def bound_items(result: ToolResult) -> ToolResult:
    """Bound the MIME type of image, audio and resource items and the URI of resource items."""
    return result.model_copy(update={"items": tuple(_bounded(item) for item in result.items)})


# --------------------------------------------------------------------------- result path

NON_TEXT_NOTICE = "[proxy notice: non-text content was withheld because it cannot be inspected]"
STRUCTURED_OMITTED_NOTICE = (
    "[proxy notice: structured output was omitted because it exceeds the inspection budget]"
)


@dataclass(frozen=True)
class GuardCandidate:
    """Unmarked content only; notices are proxy-authored and stay outside the boundary."""

    result: ToolResult
    synthesized: int
    notes: tuple[ResultNote, ...]
    source_indices: tuple[int | None, ...]  # None = appended structured text
    withheld_indices: tuple[int, ...]
    notices: tuple[str, ...]


def select_guard_candidate(result: ToolResult, *, max_chars: int, non_text: str) -> GuardCandidate:
    """Select a leading character-bounded candidate; structured text is all-or-nothing.

    Images, audio, binary resources and unknown non-text blocks are excluded when withholding.
    The transport rebuilds every field, so no excluded payload survives via an attachment.
    """
    if type(max_chars) is not int or max_chars < 1 or non_text not in ("withhold", "forward"):
        raise ValueError("invalid candidate settings")
    conversion = convert_structured(result, cap=False)
    converted = bound_items(conversion.result)
    original_count = len(result.items)
    total = sum(len(item.text or "") for item in converted.items)
    left = max_chars
    items: list[ContentItem] = []
    indices: list[int | None] = []
    withheld: list[int] = []
    notes = list(conversion.notes)
    notices: list[str] = []
    synthesized = 0
    truncated = False
    text_ended = False
    for index, item in enumerate(converted.items):
        appended = index >= original_count
        if item.text is None:
            if non_text == "withhold":
                withheld.append(index)
            else:
                items.append(item)
                indices.append(index)
            continue
        text = item.text
        if appended:
            if len(text) > left or text_ended:
                truncated = True
                notices.append(STRUCTURED_OMITTED_NOTICE)
                continue
            synthesized += 1
        elif text_ended:
            truncated = truncated or bool(text)
            continue
        elif len(text) > left:
            text = text[:left]  # Python string slicing ends on a character boundary
            truncated = text_ended = True
        if text or not item.text:
            items.append(item.model_copy(update={"text": text}))
            indices.append(None if appended else index)
            left -= len(text)
    if withheld:
        notes.append(ResultNote.NON_TEXT_WITHHELD)
    if truncated:
        notes.append(ResultNote.OUTPUT_TRUNCATED)
        kept = sum(len(item.text or "") for item in items)
        notices.append(
            f"[proxy notice: output is incomplete; {kept} of {total} characters retained]"
        )
    return GuardCandidate(
        result=converted.model_copy(update={"items": tuple(items)}),
        synthesized=synthesized,
        notes=tuple(notes),
        source_indices=tuple(indices),
        withheld_indices=tuple(withheld),
        notices=tuple(notices),
    )


@dataclass(frozen=True)
class PreparedResult:
    """The marked result a marking mode sends, and the notes ``check_result`` records."""

    result: ToolResult  # converted, bounded and marked; ``structured`` is ``None``
    synthesized: int  # appended text items after the upstream's items
    notes: tuple[ResultNote, ...]


def prepare_result(
    result: ToolResult, marker: ResultMarker, *, server_id: str, tool_name: str
) -> PreparedResult:
    """The pure result path of a marking mode (ADR-0006 section 5, ADR-0007 "Order").

    Converts structured output, bounds MIME types and URIs, runs the single collision check on
    the exact result that will be marked (noting ``MARKING_COLLISION_WITHHELD``), then marks it.
    Exceptions from the marker propagate; the caller withholds the result.
    """
    conversion = convert_structured(result)
    converted = bound_items(conversion.result)
    notes = conversion.notes
    if marker.would_withhold(converted):
        notes = (*notes, ResultNote.MARKING_COLLISION_WITHHELD)
    marked = marker(converted, server_id=server_id, tool_name=tool_name)
    return PreparedResult(result=marked, synthesized=conversion.synthesized, notes=notes)
