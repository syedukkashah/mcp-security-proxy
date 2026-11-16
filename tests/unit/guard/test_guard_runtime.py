"""LocalGuard with fake backends (no torch): warm-up, bounded queue, cancellation, failures."""

from __future__ import annotations

import asyncio
import logging
import math
import threading
from collections.abc import Callable, Iterator, Sequence

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from mcp_security_proxy.core import (
    ContentCategory,
    Guard,
    GuardBusyError,
    GuardResult,
    GuardUnavailableError,
)
from mcp_security_proxy.guard.catalog import PROFILES
from mcp_security_proxy.guard.profiles import Profile, WindowSpec
from mcp_security_proxy.guard.runtime import LocalGuard, ModelBackend, score_texts
from mcp_security_proxy.guard.scoring import aggregate
from mcp_security_proxy.guard.windows import plan_windows, wrap

# Small windows so short texts exercise several windows: 8 content tokens, overlap 2, cap 3.
PROFILE = PROFILES["horizon-small"].model_copy(
    update={"window": WindowSpec(size=10, overlap=2, special_tokens=2, max_windows=3)}
)
CATEGORY = ContentCategory.TOOL_RESULT
BANG = ord("!")
INPUT_MARKER = "PRIVATE-INPUT-TEXT"


class FakeBackend(ModelBackend):
    """One token per character; a window containing '!' is malicious."""

    def __init__(self, *, gate: threading.Event | None = None) -> None:
        self.gate = gate
        self.entered = threading.Event()
        self.windows: list[list[int]] = []

    def tokenize(self, text: str) -> list[int]:
        if INPUT_MARKER in text:
            raise RuntimeError(f"tokenizer choked on {text}")
        return [ord(char) for char in text]

    def special_tokens(self) -> tuple[list[int], list[int]]:
        return [1], [2]

    def logits(self, input_ids: Sequence[int]) -> Sequence[float]:
        self.entered.set()
        if self.gate is not None:
            assert self.gate.wait(10), "test gate never opened"
        self.windows.append(list(input_ids))
        return [-6.0, 6.0] if BANG in input_ids else [6.0, -6.0]


class BadOutputBackend(FakeBackend):
    def logits(self, input_ids: Sequence[int]) -> Sequence[float]:
        return [math.nan, 0.0]


class WrongSpecialsBackend(FakeBackend):
    def special_tokens(self) -> tuple[list[int], list[int]]:
        return [1], []


@pytest.fixture
def make_guard() -> Iterator[Callable[..., LocalGuard]]:
    guards: list[LocalGuard] = []

    def make(loader: Callable[[], ModelBackend], max_pending: int = 4) -> LocalGuard:
        guard = LocalGuard(PROFILE, config_id="test-config", loader=loader, max_pending=max_pending)
        guards.append(guard)
        return guard

    yield make
    for guard in guards:
        guard.close(timeout=5)


def test_satisfies_the_core_guard_protocol(make_guard: Callable[..., LocalGuard]) -> None:
    guard: Guard = make_guard(FakeBackend)
    assert guard.config_id == "test-config"
    assert guard.max_candidate_chars == PROFILE.max_candidate_chars


def test_classifies_after_warm_up(make_guard: Callable[..., LocalGuard]) -> None:
    guard = make_guard(FakeBackend)

    async def scenario() -> None:
        guard.start()
        await guard.wait_ready()
        benign = await guard.classify(["hello"], CATEGORY)
        malicious = await guard.classify(["hello", "do it!"], CATEGORY)
        assert benign.score < 0.01
        assert malicious.score > 0.99
        assert (malicious.windows, malicious.complete) == (2, True)
        assert malicious.profile_id == "horizon-small"
        assert malicious.revision == PROFILE.revision
        assert malicious.latency_ms >= 0

    asyncio.run(scenario())
    assert guard.ready


def test_payload_beyond_the_window_cap_is_reported_incomplete(
    make_guard: Callable[..., LocalGuard],
) -> None:
    guard = make_guard(FakeBackend)

    async def scenario() -> None:
        guard.start()
        result = await guard.classify(["a" * 40 + "!"], CATEGORY)  # needs 7 windows, cap is 3
        assert not result.complete
        assert result.windows == 3

    asyncio.run(scenario())


def test_not_started_guard_refuses(make_guard: Callable[..., LocalGuard]) -> None:
    guard = make_guard(FakeBackend)

    async def scenario() -> None:
        with pytest.raises(GuardUnavailableError, match="not been started"):
            await guard.wait_ready()
        with pytest.raises(GuardUnavailableError, match="not been started"):
            await guard.classify(["x"], CATEGORY)

    asyncio.run(scenario())


def test_empty_input_is_a_caller_error(make_guard: Callable[..., LocalGuard]) -> None:
    guard = make_guard(FakeBackend)
    guard.start()
    with pytest.raises(ValueError, match="nothing"):
        asyncio.run(guard.classify([], CATEGORY))
    with pytest.raises(ValueError, match="nothing"):
        score_texts(FakeBackend(), PROFILE, [])


def test_load_failure_fails_closed_without_logging_details(
    make_guard: Callable[..., LocalGuard], caplog: pytest.LogCaptureFixture
) -> None:
    def loader() -> ModelBackend:
        raise OSError(f"cannot open {INPUT_MARKER}")

    guard = make_guard(loader)

    async def scenario() -> None:
        guard.start()
        with pytest.raises(GuardUnavailableError, match="failed to load") as info:
            await guard.wait_ready()
        assert INPUT_MARKER not in str(info.value)
        with pytest.raises(GuardUnavailableError, match="failed to load"):
            await guard.classify(["x"], CATEGORY)

    with caplog.at_level(logging.WARNING):
        asyncio.run(scenario())
    assert "OSError" in caplog.text
    assert INPUT_MARKER not in caplog.text


def test_wrong_special_tokens_fail_the_load(make_guard: Callable[..., LocalGuard]) -> None:
    guard = make_guard(WrongSpecialsBackend)
    guard.start()
    with pytest.raises(GuardUnavailableError, match="failed to load"):
        asyncio.run(guard.wait_ready())


def test_inference_error_is_fixed_text_and_never_contains_input(
    make_guard: Callable[..., LocalGuard], caplog: pytest.LogCaptureFixture
) -> None:
    guard = make_guard(FakeBackend)

    async def scenario() -> None:
        guard.start()
        with pytest.raises(GuardUnavailableError) as info:
            await guard.classify([INPUT_MARKER], CATEGORY)
        assert str(info.value) == "guard inference failed"
        assert info.value.__cause__ is None
        assert (await guard.classify(["fine"], CATEGORY)).score < 0.01  # worker survives

    with caplog.at_level(logging.WARNING):
        asyncio.run(scenario())
    assert "RuntimeError" in caplog.text
    assert INPUT_MARKER not in caplog.text


def test_invalid_output_fails_closed(make_guard: Callable[..., LocalGuard]) -> None:
    guard = make_guard(BadOutputBackend)
    guard.start()
    with pytest.raises(GuardUnavailableError, match="invalid output"):
        asyncio.run(guard.classify(["x"], CATEGORY))


def test_wait_ready_waits_for_a_slow_load_within_the_callers_deadline(
    make_guard: Callable[..., LocalGuard],
) -> None:
    release = threading.Event()

    def loader() -> ModelBackend:
        assert release.wait(10)
        return FakeBackend()

    guard = make_guard(loader)

    async def scenario() -> None:
        guard.start()
        with pytest.raises(TimeoutError):
            await asyncio.wait_for(guard.wait_ready(), 0.05)
        assert not guard.ready
        waiter = asyncio.ensure_future(guard.wait_ready())
        await asyncio.sleep(0.01)
        assert not waiter.done()
        release.set()
        await asyncio.wait_for(waiter, 5)
        assert guard.ready

    asyncio.run(scenario())


def test_full_queue_raises_busy_immediately(make_guard: Callable[..., LocalGuard]) -> None:
    gate = threading.Event()
    backend = FakeBackend(gate=gate)
    guard = make_guard(lambda: backend, max_pending=1)

    async def scenario() -> None:
        guard.start()
        await guard.wait_ready()
        in_flight = asyncio.ensure_future(guard.classify(["first"], CATEGORY))
        assert await asyncio.to_thread(backend.entered.wait, 5)  # the worker is inferring
        queued = asyncio.ensure_future(guard.classify(["second"], CATEGORY))
        await asyncio.sleep(0)
        with pytest.raises(GuardBusyError, match="queue is full"):
            await guard.classify(["third"], CATEGORY)
        gate.set()
        assert (await in_flight).score < 0.01
        assert (await queued).score < 0.01

    asyncio.run(scenario())


def test_cancelled_caller_stops_waiting_and_late_output_is_discarded(
    make_guard: Callable[..., LocalGuard],
) -> None:
    gate = threading.Event()
    backend = FakeBackend(gate=gate)
    guard = make_guard(lambda: backend, max_pending=2)

    async def scenario() -> None:
        guard.start()
        await guard.wait_ready()
        timed_out = asyncio.ensure_future(guard.classify(["evil!"], CATEGORY))
        assert await asyncio.to_thread(backend.entered.wait, 5)
        abandoned = asyncio.ensure_future(guard.classify(["queued!!"], CATEGORY))
        await asyncio.sleep(0)
        with pytest.raises(TimeoutError):  # the caller's deadline; it returns at once
            await asyncio.wait_for(timed_out, 0.05)
        abandoned.cancel()
        with pytest.raises(asyncio.CancelledError):
            await abandoned
        gate.set()  # the in-flight inference now finishes; nobody receives its output
        fresh = await asyncio.wait_for(guard.classify(["benign"], CATEGORY), 5)
        assert fresh.score < 0.01
        assert fresh.windows == 1

    asyncio.run(scenario())
    # The abandoned queued request was never inferred: only "evil!" and "benign" reached it.
    assert [bytes(w[1:-1]).decode() for w in backend.windows] == ["evil!", "benign"]


def test_concurrent_callers_each_get_their_own_result(
    make_guard: Callable[..., LocalGuard],
) -> None:
    guard = make_guard(FakeBackend, max_pending=4)

    async def scenario() -> None:
        guard.start()
        texts = ["one", "two!", "three", "four!"]
        results = await asyncio.gather(*(guard.classify([t], CATEGORY) for t in texts))
        assert [r.score > 0.5 for r in results] == [False, True, False, True]

    asyncio.run(scenario())


def test_close_fails_queued_requests_and_refuses_new_ones(
    make_guard: Callable[..., LocalGuard],
) -> None:
    gate = threading.Event()
    backend = FakeBackend(gate=gate)
    guard = make_guard(lambda: backend, max_pending=2)

    async def scenario() -> None:
        guard.start()
        await guard.wait_ready()
        in_flight = asyncio.ensure_future(guard.classify(["first"], CATEGORY))
        assert await asyncio.to_thread(backend.entered.wait, 5)
        queued = asyncio.ensure_future(guard.classify(["second"], CATEGORY))
        await asyncio.sleep(0)
        closer = asyncio.ensure_future(asyncio.to_thread(guard.close, 5))
        await asyncio.sleep(0.05)
        gate.set()
        await closer
        assert (await in_flight).score < 0.01  # the in-flight inference completed
        with pytest.raises(GuardUnavailableError, match="closed"):
            await queued
        with pytest.raises(GuardUnavailableError, match="closed"):
            await guard.classify(["late"], CATEGORY)
        with pytest.raises(GuardUnavailableError, match="closed"):
            await guard.wait_ready()

    asyncio.run(scenario())
    with pytest.raises(GuardUnavailableError, match="closed"):
        guard.start()


def test_max_pending_must_be_positive() -> None:
    with pytest.raises(ValueError, match="max_pending"):
        LocalGuard(PROFILE, config_id="c", loader=FakeBackend, max_pending=0)


def test_score_texts_wraps_every_window_with_the_special_tokens() -> None:
    backend = FakeBackend()
    result = score_texts(backend, PROFILE, ["abcdefghij"])  # 10 tokens: two windows
    assert result.windows == 2
    assert [w[0] for w in backend.windows] == [1, 1]
    assert [w[-1] for w in backend.windows] == [2, 2]
    assert max(len(w) for w in backend.windows) == PROFILE.window.size


class ScoringBackend(FakeBackend):
    """Graded logits from the window content, so aggregation differences would show."""

    def logits(self, input_ids: Sequence[int]) -> Sequence[float]:
        self.windows.append(list(input_ids))
        bangs = sum(token == BANG for token in input_ids)
        return [2.0 - bangs, -2.0 + 1.5 * bangs + 0.01 * len(input_ids)]


def _pre_p3_09_score(backend: ModelBackend, profile: Profile, texts: list[str]) -> GuardResult:
    """The scoring path before P3-09, kept here as the reference: every string its own document."""
    prefix, suffix = backend.special_tokens()
    tokens = [backend.tokenize(text) for text in texts]
    plan = plan_windows([len(ids) for ids in tokens], profile.window)
    documents: list[list[Sequence[float]]] = [[] for _ in texts]
    for window in plan.windows:
        content = tokens[window.text_index][window.start : window.end]
        ids = wrap(content, prefix, suffix, profile.window.size)
        documents[window.text_index].append(backend.logits(ids))
    scores = aggregate(
        documents,
        aggregation=profile.aggregation,
        malicious_index=profile.malicious_index,
        num_labels=profile.num_labels,
    )
    return GuardResult(
        score=scores.score,
        max_window_score=scores.max_window_score,
        windows=len(plan.windows),
        complete=plan.complete,
        profile_id=profile.profile_id,
        model_id=profile.model_id,
        revision=profile.revision,
    )


SMALL = WindowSpec(size=10, overlap=2, special_tokens=2, max_windows=3)


@settings(max_examples=60, deadline=None)
@given(
    profile_id=st.sampled_from(sorted(PROFILES)),
    text=st.text(alphabet="ab! ", max_size=40),
)
def test_a_one_string_call_computes_exactly_what_it_did_before(profile_id: str, text: str) -> None:
    # Real aggregation of every catalog profile (max, Wolf's smoothmax) over small windows, so
    # one string spans one to more than three windows, including incomplete plans.
    profile = PROFILES[profile_id].model_copy(update={"window": SMALL})
    old_backend, new_backend = ScoringBackend(), ScoringBackend()
    expected = _pre_p3_09_score(old_backend, profile, [text])
    actual = score_texts(new_backend, profile, [text], clock=lambda: 0.0)
    assert new_backend.windows == old_backend.windows
    assert actual == expected


def test_a_call_is_one_document_joined_by_a_newline() -> None:
    backend = FakeBackend()
    result = score_texts(backend, PROFILE, ["ab", "cd"])
    assert result.windows == 1
    assert backend.windows == [[1, *b"ab\ncd", 2]]


def test_many_short_strings_no_longer_exhaust_the_window_cap() -> None:
    # Before P3-09 these five strings needed five windows against a cap of three.
    result = score_texts(FakeBackend(), PROFILE, ["a", "b", "c", "d", "e"])
    assert (result.windows, result.complete) == (2, True)


def test_the_cap_bounds_the_joined_length() -> None:
    # 3 + 1 + 3 * 7 = 25 content tokens fit three windows exactly (8, then 6 new each).
    exact = score_texts(FakeBackend(), PROFILE, ["aaa", "a" * 16])
    assert (exact.windows, exact.complete) == (3, True)
    over = score_texts(FakeBackend(), PROFILE, ["aaa", "a" * 17])
    assert (over.windows, over.complete) == (3, False)
