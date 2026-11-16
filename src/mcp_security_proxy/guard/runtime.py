"""The local guard: one worker thread, a bounded queue, background warm-up (ADR-0009 6-7).

``LocalGuard`` implements ``core.Guard`` over a ``ModelBackend`` (tokenizer + classifier). The
real backend (``transformers_backend.py``) imports ``torch`` lazily; tests use fakes.

* **Warm-up.** ``start()`` launches one daemon thread. It first loads the backend (the slow
  part), then serves inference requests one at a time. ``wait_ready()`` returns once loading
  succeeded and raises ``GuardUnavailableError`` if it failed; callers bound it with their own
  deadline (plan section 4.6).
* **Bounded queue.** At most ``max_pending`` requests wait behind the one being inferred. A full
  queue raises ``GuardBusyError`` immediately, without waiting.
* **Cancellation.** A caller whose deadline expires stops waiting at once. A queued request it
  abandoned is skipped; an in-flight inference cannot be interrupted, runs to completion, and
  its output is discarded (plan section 4.7).
* **Failures** raise ``GuardUnavailableError`` with fixed messages. Input text is never logged
  and never placed in an exception: only exception type names are logged.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import queue
import threading
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from enum import Enum

from mcp_security_proxy.core import (
    ContentCategory,
    GuardBusyError,
    GuardResult,
    GuardUnavailableError,
)
from mcp_security_proxy.guard.profiles import Profile
from mcp_security_proxy.guard.scoring import InvalidModelOutputError, aggregate
from mcp_security_proxy.guard.windows import join_texts, plan_windows, wrap

__all__ = ["BackendLoader", "LocalGuard", "ModelBackend", "score_texts"]

_log = logging.getLogger(__name__)

MSG_NOT_STARTED = "guard has not been started"
MSG_LOAD_FAILED = "guard model failed to load"
MSG_CLOSED = "guard is closed"
MSG_BUSY = "guard inference queue is full"
MSG_INFERENCE = "guard inference failed"
MSG_INVALID = "guard model returned invalid output"
MSG_SPECIALS = "guard tokenizer special tokens do not match the profile"


class ModelBackend:
    """A loaded tokenizer and classifier. Subclasses implement the three methods."""

    def tokenize(self, text: str) -> list[int]:
        """Token IDs of ``text`` without special tokens and without truncation."""
        raise NotImplementedError

    def special_tokens(self) -> tuple[list[int], list[int]]:
        """Token IDs added before and after each window's content."""
        raise NotImplementedError

    def logits(self, input_ids: Sequence[int]) -> Sequence[float]:
        """Class logits for one window (special tokens included)."""
        raise NotImplementedError


BackendLoader = Callable[[], ModelBackend]


def check_special_tokens(backend: ModelBackend, profile: Profile) -> tuple[list[int], list[int]]:
    """The backend's special tokens, if they use exactly the room the profile reserves."""
    prefix, suffix = backend.special_tokens()
    if len(prefix) + len(suffix) != profile.window.special_tokens:
        raise GuardUnavailableError(MSG_SPECIALS)
    return list(prefix), list(suffix)


def score_texts(
    backend: ModelBackend,
    profile: Profile,
    texts: Sequence[str],
    *,
    clock: Callable[[], float] = time.perf_counter,
) -> GuardResult:
    """Classify ``texts`` synchronously on the calling thread (the worker, or ``validate``).

    The texts of one call are one document: joined in order with one newline (``join_texts``),
    tokenized once and windowed as a whole, so a one-string call scores that string exactly as
    before P3-09. Raises ``ValueError`` for empty input and ``InvalidModelOutputError`` for bad
    logits; any backend exception propagates (the worker turns it into a fixed
    ``GuardUnavailableError``).
    """
    document = join_texts(texts)
    started = clock()
    prefix, suffix = check_special_tokens(backend, profile)
    tokens = backend.tokenize(document)
    plan = plan_windows([len(tokens)], profile.window)
    windows: list[Sequence[float]] = []
    for window in plan.windows:
        ids = wrap(tokens[window.start : window.end], prefix, suffix, profile.window.size)
        windows.append(backend.logits(ids))
    scores = aggregate(
        [windows],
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
        latency_ms=max(0.0, (clock() - started) * 1000.0),
    )


class _State(Enum):
    NEW = "new"
    LOADING = "loading"
    READY = "ready"
    FAILED = "failed"


@dataclass
class _Job:
    texts: tuple[str, ...]
    loop: asyncio.AbstractEventLoop
    future: asyncio.Future[GuardResult]
    abandoned: threading.Event = field(default_factory=threading.Event)


def _deliver(
    loop: asyncio.AbstractEventLoop,
    future: asyncio.Future[GuardResult] | asyncio.Future[None],
    outcome: object,
) -> None:
    """Complete ``future`` on its own loop, unless it is already done (cancelled: discarded)."""

    def complete() -> None:
        if future.done():
            return
        if isinstance(outcome, BaseException):
            future.set_exception(outcome)
        else:
            future.set_result(outcome)  # type: ignore[arg-type]

    # RuntimeError: the caller's loop is closed, so nobody is waiting any more.
    with contextlib.suppress(RuntimeError):
        loop.call_soon_threadsafe(complete)


class LocalGuard:
    """``core.Guard`` over a model backend loaded and served by one background thread."""

    def __init__(
        self,
        profile: Profile,
        *,
        config_id: str,
        loader: BackendLoader,
        max_pending: int = 4,
        clock: Callable[[], float] = time.perf_counter,
    ) -> None:
        if max_pending < 1:
            raise ValueError("max_pending must be at least 1")
        self._profile = profile
        self._config_id = config_id
        self._loader = loader
        self._clock = clock
        self._queue: queue.Queue[_Job | None] = queue.Queue(maxsize=max_pending)
        self._lock = threading.Lock()
        self._state = _State.NEW
        self._closing = False
        self._thread: threading.Thread | None = None
        self._waiters: list[tuple[asyncio.AbstractEventLoop, asyncio.Future[None]]] = []

    @property
    def config_id(self) -> str:
        return self._config_id

    @property
    def max_candidate_chars(self) -> int:
        return self._profile.max_candidate_chars

    @property
    def profile(self) -> Profile:
        return self._profile

    @property
    def ready(self) -> bool:
        return self._state is _State.READY and not self._closing

    def start(self) -> None:
        """Start the background warm-up and inference thread (once)."""
        with self._lock:
            if self._closing:
                raise GuardUnavailableError(MSG_CLOSED)
            if self._thread is not None:
                return
            self._state = _State.LOADING
            self._thread = threading.Thread(
                target=self._run, name="mcp-security-proxy-guard", daemon=True
            )
            self._thread.start()

    def close(self, timeout: float | None = None) -> None:
        """Stop accepting requests; queued ones fail. An in-flight inference finishes first."""
        with self._lock:
            self._closing = True
            thread = self._thread
        with contextlib.suppress(queue.Full):  # wakes an idle worker; a busy one sees the flag
            self._queue.put_nowait(None)
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout)

    async def wait_ready(self) -> None:
        loop = asyncio.get_running_loop()
        with self._lock:
            if self._closing:
                raise GuardUnavailableError(MSG_CLOSED)
            if self._state is _State.READY:
                return
            if self._state is _State.FAILED:
                raise GuardUnavailableError(MSG_LOAD_FAILED)
            if self._thread is None:
                raise GuardUnavailableError(MSG_NOT_STARTED)
            future: asyncio.Future[None] = loop.create_future()
            self._waiters.append((loop, future))
        await future

    async def classify(self, texts: Sequence[str], category: ContentCategory) -> GuardResult:
        """Classify on the worker thread. ``category`` selects thresholds in the pipeline only:
        the same model scores every category."""
        if not texts:
            raise ValueError("nothing to classify")
        loop = asyncio.get_running_loop()
        job = _Job(tuple(texts), loop, loop.create_future())
        with self._lock:
            if self._state is _State.FAILED:
                raise GuardUnavailableError(MSG_LOAD_FAILED)
            if self._closing:
                raise GuardUnavailableError(MSG_CLOSED)
            if self._thread is None:
                raise GuardUnavailableError(MSG_NOT_STARTED)
            try:
                self._queue.put_nowait(job)
            except queue.Full:
                raise GuardBusyError(MSG_BUSY) from None
        try:
            return await job.future
        except asyncio.CancelledError:
            job.abandoned.set()  # still queued: skipped; in flight: output discarded
            raise

    # ----------------------------------------------------------------- worker thread

    def _notify_waiters(self, error: str | None) -> None:
        waiters, self._waiters = self._waiters, []
        for loop, future in waiters:
            _deliver(loop, future, None if error is None else GuardUnavailableError(error))

    def _drain(self, message: str) -> None:
        while True:
            try:
                job = self._queue.get_nowait()
            except queue.Empty:
                return
            if job is not None:
                _deliver(job.loop, job.future, GuardUnavailableError(message))

    def _run(self) -> None:
        try:
            backend = self._loader()
            check_special_tokens(backend, self._profile)
        except Exception as exc:  # every load failure fails closed
            _log.warning("guard model failed to load: %s", type(exc).__name__)
            with self._lock:
                self._state = _State.FAILED
                self._notify_waiters(MSG_LOAD_FAILED)
                self._drain(MSG_LOAD_FAILED)
            return
        with self._lock:
            self._state = _State.READY
            self._notify_waiters(None)
        self._serve(backend)
        with self._lock:
            self._drain(MSG_CLOSED)

    def _serve(self, backend: ModelBackend) -> None:
        while not self._closing:
            job = self._queue.get()
            if job is None:
                continue  # close() wake-up; the loop condition decides
            if job.abandoned.is_set():
                continue
            outcome: GuardResult | GuardUnavailableError
            try:
                outcome = score_texts(backend, self._profile, job.texts, clock=self._clock)
            except InvalidModelOutputError:
                outcome = GuardUnavailableError(MSG_INVALID)
            except Exception as exc:  # every inference failure fails closed
                _log.warning("guard inference failed: %s", type(exc).__name__)
                outcome = GuardUnavailableError(MSG_INFERENCE)
            _deliver(job.loop, job.future, outcome)
