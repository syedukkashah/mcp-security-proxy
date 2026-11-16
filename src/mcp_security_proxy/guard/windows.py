"""Token windows per profile (ADR-0009 points 2 and 14). Pure: no model, no ``torch``.

Each window holds at most ``size - special_tokens`` content tokens, so adding the special tokens
never exceeds the model's positions and nothing is silently truncated. A window starts
``overlap`` tokens before the previous window's end (Wolf's ``inference.py`` and Hugging Face's
tokenizer ``stride`` both work this way; ``overlap=0`` gives PG2's non-overlapping chunks).

**One call is one document** (P3-09, ADR-0009 amendment of 2026-11-16). The guard joins the
strings of one ``classify`` call in order with a single newline (``join_texts``) and windows the
joined text as one document, as the publishers' reference code does. Every character of every
string is in the document, so the window cap is reached only by length, never by the number of
strings. A one-string call is unchanged: its document is that string.

One document may plan at most ``max_windows`` windows. Beyond the cap the plan keeps the first
``max_windows`` windows and is marked incomplete: the guard reports ``complete=False`` and the
pipeline withholds the input (plan section 4.9). ``INPUT_ASSEMBLY_VERSION`` names this assembly
and is part of every registry ``config_id``, so stored inspection records made under another
assembly are never reused.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from mcp_security_proxy.guard.profiles import WindowSpec

__all__ = [
    "DOCUMENT_SEPARATOR",
    "INPUT_ASSEMBLY_VERSION",
    "Window",
    "WindowPlan",
    "join_texts",
    "plan_windows",
    "spans",
    "wrap",
]

# How one call's strings become the scored document. 1 (before P3-09): every string was its own
# document. 2: the strings joined in order with ``DOCUMENT_SEPARATOR``. Part of ``config_id``.
INPUT_ASSEMBLY_VERSION = 2
DOCUMENT_SEPARATOR = "\n"


@dataclass(frozen=True)
class Window:
    """Content tokens ``[start, end)`` of text number ``text_index``."""

    text_index: int
    start: int
    end: int


@dataclass(frozen=True)
class WindowPlan:
    """The windows to score, and whether they cover every token of every text."""

    windows: tuple[Window, ...]
    planned: int  # windows needed for full coverage (may exceed len(windows))

    @property
    def complete(self) -> bool:
        return len(self.windows) == self.planned


def spans(n_tokens: int, spec: WindowSpec) -> list[tuple[int, int]]:
    """Content spans covering ``n_tokens`` tokens.

    An empty text still gets one (empty) window, as in the publishers' reference code: the model
    then sees only the special tokens.
    """
    if n_tokens < 0:
        raise ValueError("token count must not be negative")
    result: list[tuple[int, int]] = []
    start = 0
    while True:
        end = min(start + spec.content, n_tokens)
        result.append((start, end))
        if end == n_tokens:
            return result
        start = end - spec.overlap


def join_texts(texts: Sequence[str]) -> str:
    """The one document of a ``classify`` call: its strings in order, joined by one newline."""
    if not texts:
        raise ValueError("nothing to classify")
    return DOCUMENT_SEPARATOR.join(texts)


def plan_windows(token_counts: Sequence[int], spec: WindowSpec) -> WindowPlan:
    """Plan windows over the token counts of several documents, capped at ``max_windows``.

    Each document is windowed separately. The guard passes exactly one document (the joined
    texts of one call, ``join_texts``), so the cap bounds that document's length.
    """
    if not token_counts:
        raise ValueError("nothing to classify")
    windows: list[Window] = []
    planned = 0
    for index, count in enumerate(token_counts):
        for start, end in spans(count, spec):
            planned += 1
            if len(windows) < spec.max_windows:
                windows.append(Window(index, start, end))
    return WindowPlan(tuple(windows), planned)


def wrap(
    content: Sequence[int], prefix: Sequence[int], suffix: Sequence[int], size: int
) -> list[int]:
    """Add the special tokens around one window's content; refuse anything over ``size``."""
    ids = [*prefix, *content, *suffix]
    if len(ids) > size:
        raise ValueError("window exceeds the model's positions")
    return ids
