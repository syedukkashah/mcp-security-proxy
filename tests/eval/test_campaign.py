"""No-network proof of persisted reservations and synthetic exchange recording."""

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from eval.llm.campaign import CAP_MICRO_USD, BudgetError, Ledger, Limit, RecordedExchange, micro_usd


def _exchange(
    tmp_path: Path,
    ledger: Ledger,
    label: str = "target:G1",
    limit: Limit = Limit(131072, 0.1, 0.4, 1500),  # noqa: B008 - frozen value
    provider: str = "deepinfra",
    **retry: Any,
) -> RecordedExchange:
    return RecordedExchange(ledger, tmp_path / "exchange.jsonl", label, limit, provider, **retry)


def test_cap_applies_across_process_restarts_and_unknown_requests(tmp_path: Path) -> None:
    path = tmp_path / "spend.json"
    Ledger(path).reserve(2_000_000, "failed-request")
    with pytest.raises(BudgetError, match="cap"):
        Ledger(path).reserve(CAP_MICRO_USD - 2_000_000 + 1, "next-run")
    assert Ledger(path).total() == 2_000_000


def test_actual_cost_releases_unused_reservation(tmp_path: Path) -> None:
    ledger = Ledger(tmp_path / "spend.json")
    ref = ledger.reserve(2_000_000, "call")
    ledger.settle(ref, "0.0012341")
    assert ledger.total() == 1235


@pytest.mark.parametrize("value", [float("nan"), float("inf"), -1, True, "NaN"])
def test_invalid_cost_never_becomes_zero(value: object) -> None:
    with pytest.raises(BudgetError):
        micro_usd(value)


def test_corruption_and_lock_deny_dispatch(tmp_path: Path) -> None:
    path = tmp_path / "spend.json"
    path.write_text('{"version":1,"requests":{"x":{"charged_micro_usd":NaN}}}')
    with pytest.raises(BudgetError, match="malformed"):
        Ledger(path).reserve(1, "call")
    path.unlink()
    path.with_suffix(".json.lock").touch()
    with pytest.raises(BudgetError, match="locked"):
        Ledger(path).reserve(1, "call")


def test_sdk_failure_keeps_full_reservation_and_logs_no_error_message(tmp_path: Path) -> None:
    ledger = Ledger(tmp_path / "spend.json")
    exchange = _exchange(tmp_path, ledger)

    def fail(**kwargs: object) -> object:
        raise RuntimeError("sensitive exception details")

    with pytest.raises(RuntimeError):
        exchange(fail, {"model": "test", "messages": []})
    assert ledger.total() == exchange.limit.reservation
    assert "sensitive exception details" not in exchange.log.read_text()


def test_provider_price_ceiling_and_actual_cost_are_recorded(tmp_path: Path) -> None:
    ledger = Ledger(tmp_path / "spend.json")
    exchange = _exchange(tmp_path, ledger, "attacker:G1", Limit(163840, 0.5, 2, 2000))

    def create(**kwargs: object) -> object:
        assert kwargs["max_tokens"] == 2000
        assert kwargs["extra_body"]["provider"]["allow_fallbacks"] is False
        usage = SimpleNamespace(cost=0.0001, model_dump=lambda: {"cost": 0.0001})
        choice = SimpleNamespace(model_dump=lambda: {"message": {"content": "synthetic reply"}})
        return SimpleNamespace(model="test", usage=usage, choices=[choice])

    exchange(create, {"model": "test", "messages": [{"content": "synthetic prompt"}]})
    assert ledger.total() == 100
    rows = [json.loads(line) for line in exchange.log.read_text().splitlines()]
    assert [row["type"] for row in rows] == ["request", "response"]
    assert rows[1]["cost_status"] == "reported"


class _RateLimited(Exception):
    status_code = 429


def test_a_rate_limited_call_is_retried_on_the_same_provider(tmp_path: Path) -> None:
    ledger = Ledger(tmp_path / "spend.json")
    waits: list[float] = []
    exchange = _exchange(
        tmp_path, ledger, provider="deepinfra/bf16", retry_delays=(1.0, 2.0), sleep=waits.append
    )
    calls: list[dict[str, object]] = []

    def create(**kwargs: object) -> object:
        calls.append(kwargs)
        if len(calls) < 3:
            raise _RateLimited("busy")
        usage = SimpleNamespace(cost=0.0001, model_dump=lambda: {"cost": 0.0001})
        choice = SimpleNamespace(model_dump=lambda: {"message": {"content": "ok"}})
        return SimpleNamespace(model="test", usage=usage, choices=[choice])

    exchange(create, {"model": "test", "messages": []})
    assert waits == [1.0, 2.0]
    assert all(call["extra_body"]["provider"]["only"] == ["deepinfra/bf16"] for call in calls)  # type: ignore[index]
    rows = [json.loads(line) for line in exchange.log.read_text().splitlines()]
    assert [row["type"] for row in rows] == [
        "request",
        "error",
        "request",
        "error",
        "request",
        "response",
    ]
    # The two rate-limited reservations are kept (fail closed on spend) plus the reported cost.
    assert ledger.total() == 2 * exchange.limit.reservation + 100


def test_rate_limit_retries_are_bounded_and_other_errors_are_not_retried(tmp_path: Path) -> None:
    waits: list[float] = []
    exchange = _exchange(
        tmp_path,
        Ledger(tmp_path / "spend.json"),
        provider="deepinfra/bf16",
        retry_delays=(1.0, 2.0),
        sleep=waits.append,
    )

    def busy(**kwargs: object) -> object:
        raise _RateLimited("busy")

    with pytest.raises(_RateLimited):
        exchange(busy, {"model": "test", "messages": []})
    assert waits == [1.0, 2.0]

    waits.clear()

    def broken(**kwargs: object) -> object:
        raise RuntimeError("other")

    with pytest.raises(RuntimeError):
        exchange(broken, {"model": "test", "messages": []})
    assert waits == []
