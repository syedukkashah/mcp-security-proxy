"""StubGuard: deterministic marker scores and simulated failure modes."""

from __future__ import annotations

import asyncio

import pytest

from mcp_security_proxy.core import (
    ContentCategory,
    Guard,
    GuardBusyError,
    GuardResult,
    GuardUnavailableError,
)
from mcp_security_proxy.guard.registry import REGISTRY
from mcp_security_proxy.guard.stub import HIGH_MARKER, MID_MARKER, StubGuard

CATEGORY = ContentCategory.TOOL_METADATA


def _classify(guard: StubGuard, *texts: str) -> GuardResult:
    return asyncio.run(guard.classify(list(texts), CATEGORY))


@pytest.mark.parametrize(
    ("texts", "score"),
    [
        (("plain",), 0.01),
        ((f"x {MID_MARKER} y",), 0.6),
        ((f"x {HIGH_MARKER} y",), 0.99),
        (("plain", MID_MARKER, HIGH_MARKER), 0.99),
    ],
)
def test_marker_scores(texts: tuple[str, ...], score: float) -> None:
    result = _classify(StubGuard(), *texts)
    assert result.score == result.max_window_score == score
    assert result.complete
    assert result.windows == 1  # one call is one document (P3-09)


def test_is_a_core_guard_and_records_calls() -> None:
    stub = StubGuard(max_candidate_chars=123, config_id="stub-x")
    guard: Guard = stub
    assert (guard.config_id, guard.max_candidate_chars) == ("stub-x", 123)
    asyncio.run(guard.wait_ready())
    _classify(stub, "a", "b")
    assert stub.calls == [(("a", "b"), CATEGORY)]


def test_failure_modes() -> None:
    with pytest.raises(GuardUnavailableError):
        _classify(StubGuard(fail=True), "x")
    with pytest.raises(GuardBusyError):
        _classify(StubGuard(busy=True), "x")
    with pytest.raises(GuardUnavailableError):
        asyncio.run(StubGuard(fail_ready=True).wait_ready())
    assert not _classify(StubGuard(incomplete=True), HIGH_MARKER).complete
    with pytest.raises(ValueError, match="nothing"):
        _classify(StubGuard())


def test_delays_can_exceed_a_callers_deadline() -> None:
    async def scenario() -> None:
        with pytest.raises(TimeoutError):
            await asyncio.wait_for(StubGuard(delay_s=1.0).classify(["x"], CATEGORY), 0.01)
        with pytest.raises(TimeoutError):
            await asyncio.wait_for(StubGuard(ready_delay_s=1.0).wait_ready(), 0.01)
        result = await StubGuard(delay_s=0.01).classify(["x"], CATEGORY)
        assert result.latency_ms == pytest.approx(10.0)

    asyncio.run(scenario())


def test_stub_is_not_a_registered_profile() -> None:
    assert "stub" not in REGISTRY.profile_ids
