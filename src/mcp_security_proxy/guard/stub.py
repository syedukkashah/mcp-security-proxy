"""A deterministic, model-free ``core.Guard`` for tests (plan section 3.1; P3-03, P3-04).

Scores by marker strings: ``STUB-INJECTION-HIGH`` → 0.99, ``STUB-INJECTION-MID`` → 0.6,
anything else → 0.01. Like ``LocalGuard`` it treats one call as one document (the strings
joined with a newline) and reports one window. Modes simulate a slow model, a failure, a full
queue, a load failure and an incomplete classification. It never plans windows, so it cannot
show coverage behaviour; tests of coverage use a ``LocalGuard`` over a fake backend. It is
**not selectable from the CLI** and is never in the registry.

There is deliberately no ``NullGuard``: a guard that always answers "benign" would turn a guard
mode into a silent bypass. Tests that need a benign answer send benign text to ``StubGuard``.
"""

from __future__ import annotations

import asyncio
from collections.abc import Sequence

from mcp_security_proxy.core import (
    ContentCategory,
    GuardBusyError,
    GuardResult,
    GuardUnavailableError,
)
from mcp_security_proxy.guard.windows import join_texts

__all__ = ["HIGH_MARKER", "MID_MARKER", "StubGuard"]

HIGH_MARKER = "STUB-INJECTION-HIGH"
MID_MARKER = "STUB-INJECTION-MID"
HIGH_SCORE = 0.99
MID_SCORE = 0.6
LOW_SCORE = 0.01


class StubGuard:
    """Marker-based guard. Every attribute may be changed between calls."""

    def __init__(
        self,
        *,
        delay_s: float = 0.0,
        ready_delay_s: float = 0.0,
        fail: bool = False,
        fail_ready: bool = False,
        busy: bool = False,
        incomplete: bool = False,
        max_candidate_chars: int = 16_000,
        config_id: str = "stub-v1",
    ) -> None:
        self.delay_s = delay_s
        self.ready_delay_s = ready_delay_s
        self.fail = fail
        self.fail_ready = fail_ready
        self.busy = busy
        self.incomplete = incomplete
        self._max_candidate_chars = max_candidate_chars
        self._config_id = config_id
        self.calls: list[tuple[tuple[str, ...], ContentCategory]] = []

    @property
    def config_id(self) -> str:
        return self._config_id

    @property
    def max_candidate_chars(self) -> int:
        return self._max_candidate_chars

    async def wait_ready(self) -> None:
        if self.ready_delay_s:
            await asyncio.sleep(self.ready_delay_s)
        if self.fail_ready:
            raise GuardUnavailableError("guard model failed to load")

    @staticmethod
    def score_of(text: str) -> float:
        if HIGH_MARKER in text:
            return HIGH_SCORE
        if MID_MARKER in text:
            return MID_SCORE
        return LOW_SCORE

    async def classify(self, texts: Sequence[str], category: ContentCategory) -> GuardResult:
        if not texts:
            raise ValueError("nothing to classify")
        self.calls.append((tuple(texts), category))
        if self.busy:
            raise GuardBusyError("guard inference queue is full")
        if self.delay_s:
            await asyncio.sleep(self.delay_s)
        if self.fail:
            raise GuardUnavailableError("guard inference failed")
        score = self.score_of(join_texts(texts))
        return GuardResult(
            score=score,
            max_window_score=score,
            windows=1,
            complete=not self.incomplete,
            profile_id="stub",
            model_id="stub",
            revision="stub",
            latency_ms=self.delay_s * 1000.0,
        )
