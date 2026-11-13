"""Structured output becomes marked text (ADR-0006 section 5, "F1 refinement", steps 1-3).

Some clients (Claude Code) show ``structuredContent`` to the model instead of the text, which
would bypass content marking (P2-08 finding F1). In modes where ``core.marks_results`` is true
the transport therefore never forwards ``structuredContent``. Instead:

1. **Duplicate check.** The structured part is a duplicate if some ``text`` item parses as JSON
   whose ``canonical_json`` equals ``canonical_json(structured)``. NaN and Infinity are refused
   while parsing, text over 1 MiB is skipped, and any parse error (including ``RecursionError``
   from deeply nested text) is "no match". The check fails toward appending: ``1`` and ``1.0``
   differ, and embedded text resources are not searched.
2. **Append.** Otherwise one synthesized ``text`` item is appended with ``canonical_json``, or
   ``lenient_json`` if the strict form fails (NaN, Infinity from a malicious server).
3. **Cap.** An appended item over 50,000 characters is cut, with a fixed notice.

If even ``lenient_json`` cannot serialize the value, nothing is appended and no note is added:
there is no text to show, and ``check_result`` already records
``result.structured_digest_unavailable`` for the upstream result. The result's text items are
still forwarded.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import NoReturn

from mcp_security_proxy.core import ContentItem, ResultNote, ToolResult
from mcp_security_proxy.core.structured import canonical_json, lenient_json

__all__ = [
    "MAX_APPENDED_CHARACTERS",
    "MAX_PARSED_TEXT_CHARACTERS",
    "Conversion",
    "convert_structured",
]

MAX_PARSED_TEXT_CHARACTERS = 1_048_576  # 1 MiB of characters: larger text items are not parsed
MAX_APPENDED_CHARACTERS = 50_000

_SERIALIZATION_ERRORS = (ValueError, RecursionError, TypeError)


@dataclass(frozen=True)
class Conversion:
    """The result as it will be marked and sent, and what was done to it."""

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
