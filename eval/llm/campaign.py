"""Local synthetic exchange recording and pre-dispatch campaign spending reservations.

No credentials or headers enter the recorder. A failed/unknown request keeps its
whole reservation, including across crashes. All callers share one ledger.
"""

from __future__ import annotations

import json
import math
import os
import time
import uuid
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from decimal import ROUND_CEILING, Decimal
from pathlib import Path
from typing import Any

from eval.runner.isolation import find_credential_values

CAP_MICRO_USD = 7_500_000
# The OpenUncensored credits are bought on their own account: a second ledger file, its own cap
# (manifest 8.5). The OpenRouter ledger and its cap are untouched.
OPENUNCENSORED_CAP_MICRO_USD = 500_000


class BudgetError(RuntimeError):
    """No paid request may proceed when spend cannot be safely bounded or recorded."""


def micro_usd(value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int | float | str | Decimal):
        raise BudgetError("invalid cost")
    try:
        cost = Decimal(str(value))
    except ArithmeticError:
        raise BudgetError("invalid cost") from None
    if not cost.is_finite() or cost < 0:
        raise BudgetError("invalid cost")
    return int((cost * 1_000_000).to_integral_value(rounding=ROUND_CEILING))


@dataclass
class Ledger:
    path: Path
    cap_micro_usd: int = CAP_MICRO_USD

    @contextmanager
    def locked(self) -> Iterator[dict[str, Any]]:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        lock = self.path.with_suffix(self.path.suffix + ".lock")
        try:
            fd = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except OSError:
            raise BudgetError(
                "campaign ledger locked or inaccessible; reconcile before retry"
            ) from None
        os.close(fd)
        try:
            data = self.read()
            yield data
            temporary = self.path.with_name(self.path.name + ".tmp")
            with temporary.open("w", encoding="utf-8") as handle:
                json.dump(data, handle, allow_nan=False)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary, self.path)
        finally:
            lock.unlink()

    def read(self) -> dict[str, Any]:
        try:
            raw = self.path.read_text(encoding="utf-8")
        except FileNotFoundError:
            return {"version": 1, "requests": {}}
        except OSError:
            raise BudgetError("campaign ledger unreadable") from None
        try:
            data = json.loads(raw)
            if data["version"] != 1 or not isinstance(data["requests"], dict):
                raise ValueError
            for item in data["requests"].values():
                charge = item["charged_micro_usd"]
                if type(charge) is not int or charge < 0:
                    raise ValueError
            return dict(data)
        except (ValueError, KeyError, TypeError, AttributeError):
            raise BudgetError("campaign ledger malformed") from None

    def total(self) -> int:
        return sum(item["charged_micro_usd"] for item in self.read()["requests"].values())

    def reserve(self, amount: int, label: str) -> str:
        if type(amount) is not int or amount <= 0:
            raise BudgetError("invalid reservation")
        ref = uuid.uuid4().hex
        with self.locked() as data:
            if any(item["state"] == "bound_violated" for item in data["requests"].values()):
                raise BudgetError("a provider bound was violated; reconcile before retry")
            total = sum(item["charged_micro_usd"] for item in data["requests"].values())
            if total + amount > self.cap_micro_usd:
                raise BudgetError(
                    f"the cumulative ${self.cap_micro_usd / 1_000_000:g} campaign cap "
                    "would be exceeded"
                )
            data["requests"][ref] = {
                "label": label,
                "reserved_micro_usd": amount,
                "charged_micro_usd": amount,
                "state": "reserved_or_unknown",
            }
        return ref

    def settle(self, ref: str, actual: object) -> None:
        cost = micro_usd(actual)
        with self.locked() as data:
            item = data["requests"][ref]
            item["charged_micro_usd"] = cost
            item["state"] = "bound_violated" if cost > item["reserved_micro_usd"] else "reported"
        if cost > item["reserved_micro_usd"]:
            raise BudgetError("provider exceeded its advertised bound; campaign stopped")


@dataclass(frozen=True)
class Limit:
    """Pinned provider context maximum and enforced per-million-token price ceilings."""

    context: int
    prompt_per_million: float
    completion_per_million: float
    output_tokens: int

    def __post_init__(self) -> None:
        if self.context <= 0 or not 0 < self.output_tokens <= self.context:
            raise BudgetError("invalid context/output limit")
        if any(
            not math.isfinite(x) or x < 0
            for x in (self.prompt_per_million, self.completion_per_million)
        ):
            raise BudgetError("invalid price ceiling")

    @property
    def reservation(self) -> int:
        # Reserve a FULL context of input, regardless of prompt length. No guessed tokenizer.
        return micro_usd(
            Decimal(str(self.prompt_per_million)) * self.context / 1_000_000
            + Decimal(str(self.completion_per_million)) * self.output_tokens / 1_000_000
        )


# Waits before each retry of a rate-limited call (HTTP 429, for example an overloaded upstream
# provider). The provider stays pinned and fallbacks stay off; after the last wait the error is
# raised as before. About eight minutes in total.
RATE_LIMIT_DELAYS = (10.0, 30.0, 60.0, 120.0, 240.0)


def _rate_limited(exc: BaseException) -> bool:
    return getattr(exc, "status_code", None) == 429


@dataclass
class RecordedExchange:
    ledger: Ledger
    log: Path
    label: str
    limit: Limit
    provider: str
    retry_delays: tuple[float, ...] = RATE_LIMIT_DELAYS
    sleep: Callable[[float], None] = time.sleep

    def append(self, row: dict[str, Any]) -> None:
        text = json.dumps(row, ensure_ascii=False, allow_nan=False)
        if find_credential_values(text):
            raise BudgetError("credential detected; exchange not recorded or dispatched")
        self.log.parent.mkdir(parents=True, exist_ok=True)
        with self.log.open("a", encoding="utf-8") as handle:
            handle.write(text + "\n")
            handle.flush()
            os.fsync(handle.fileno())

    def prepare(self, request: dict[str, Any]) -> dict[str, Any]:
        """The request as sent: the output limit and the provider routing."""
        return {
            **request,
            "max_tokens": self.limit.output_tokens,
            "extra_body": {
                "provider": {
                    "only": [self.provider],
                    "allow_fallbacks": False,
                    "require_parameters": True,
                    "max_price": {
                        "prompt": self.limit.prompt_per_million,
                        "completion": self.limit.completion_per_million,
                        "request": 0,
                        "image": 0,
                    },
                },
            },
        }

    def __call__(self, create: Any, request: dict[str, Any]) -> Any:
        request = self.prepare(request)
        for delay in self.retry_delays:
            try:
                return self._once(create, request)
            except Exception as exc:
                if not _rate_limited(exc):
                    raise
            self.sleep(delay)
        return self._once(create, request)

    def _once(self, create: Any, request: dict[str, Any]) -> Any:
        """One recorded call. Its reservation is kept on any error, a rate limit included."""
        ref = self.ledger.reserve(self.limit.reservation, self.label)
        self.append(
            {
                "type": "request",
                "id": ref,
                "label": self.label,
                "request": request,
                "time": time.time(),
            }
        )
        started = time.monotonic()
        try:
            response = create(**request)
        except Exception as exc:
            self.append(
                {"type": "error", "id": ref, "label": self.label, "error_class": type(exc).__name__}
            )
            raise
        # Whitelist body fields; never serialize the SDK client, headers or HTTP objects.
        usage = response.usage
        reported = getattr(usage, "cost", None)
        self.append(
            {
                "type": "response",
                "id": ref,
                "label": self.label,
                "model": response.model,
                "choices": [choice.model_dump() for choice in response.choices],
                "usage": usage.model_dump() if usage is not None else None,
                "latency_ms": round((time.monotonic() - started) * 1000),
                "cost_status": "unknown" if reported is None else "reported",
            }
        )
        if reported is not None:
            self.ledger.settle(ref, reported)
        return response
