"""A unified diff of two configuration files that never shows unmasked text (ADR-0016 decision 6).

Every line of both sides, context lines included, and both file labels pass through ``mask``
before diffing, so only masked text can reach the output. The caller supplies the mask (the
display module escapes control characters and hides environment values). Two lines that differ
only in masked parts compare equal and are not shown as a change.
"""

from __future__ import annotations

import difflib
from collections.abc import Callable

__all__ = ["masked_diff"]


def _lines(data: bytes) -> list[str]:
    # Split on LF only and drop a CR before it: other separators (lone CR, U+2028) stay inside
    # the line so the mask sees, and escapes, them. Undecodable bytes become U+FFFD.
    text = data.decode("utf-8", errors="replace")
    if not text:
        return []
    lines = text.split("\n")
    if lines[-1] == "":
        lines.pop()
    return [line.removesuffix("\r") for line in lines]


def masked_diff(
    before: bytes,
    after: bytes,
    mask: Callable[[str], str],
    *,
    before_label: str = "before",
    after_label: str = "after",
    context: int = 3,
) -> str:
    """Unified diff of ``before`` and ``after`` after masking every line; ``""`` if equal."""
    old = [mask(line) for line in _lines(before)]
    new = [mask(line) for line in _lines(after)]
    diff = difflib.unified_diff(
        old, new, fromfile=mask(before_label), tofile=mask(after_label), n=context, lineterm=""
    )
    return "\n".join(diff)
