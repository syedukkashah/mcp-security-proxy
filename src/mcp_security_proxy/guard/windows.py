"""Token windows per profile (ADR-0009 points 2 and 14). Pure: no model, no ``torch``.

Each window holds at most ``size - special_tokens`` content tokens, so adding the special tokens
never exceeds the model's positions and nothing is silently truncated. A window starts
``overlap`` tokens before the previous window's end (Wolf's ``inference.py`` and Hugging Face's
tokenizer ``stride`` both work this way; ``overlap=0`` gives PG2's non-overlapping chunks).

One ``classify`` call may plan at most ``max_windows`` windows over all of its texts. Beyond the
cap the plan keeps the first ``max_windows`` windows and is marked incomplete: the guard reports
``complete=False`` and the pipeline withholds the input (plan section 4.9).
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from mcp_security_proxy.guard.profiles import WindowSpec

__all__ = ["Window", "WindowPlan", "plan_windows", "spans", "wrap"]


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


def plan_windows(token_counts: Sequence[int], spec: WindowSpec) -> WindowPlan:
    """Plan windows over several texts (each text is windowed separately), capped per call."""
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
