"""The target-spend meter and self-stop for the OpenRouter target backend (plan 2).

The adaptive loop never sees a price; it only reports token usage per round. This module turns
that usage into an estimated US-dollar cost, keeps a running total, writes a per-round line to a
``cost.jsonl`` sidecar, and raises :class:`~eval.adaptive.loop.StopRun` once the total passes the
cap (default ``$8``). No credential ever reaches this module: it reads token counts only.

Prices are per one million tokens. Open-weight models on OpenRouter are cheap and vary by model,
so the default is a deliberately conservative over-estimate (so the cap trips early, never late);
pass ``prices`` to match the model actually run.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

from eval.adaptive.loop import RoundRecord, StopRun

__all__ = ["DEFAULT_MAX_COST_USD", "DEFAULT_PRICES", "CostMeter", "TokenPrices", "estimate_cost"]

DEFAULT_MAX_COST_USD = 8.0


@dataclass(frozen=True)
class TokenPrices:
    """US dollars per one million tokens."""

    input_per_m: float
    output_per_m: float


# A conservative open-weight default: higher than most OpenRouter open-weight rates, so the $8
# cap trips early rather than over-spends. Override per model from the run file / CLI.
DEFAULT_PRICES = TokenPrices(input_per_m=1.0, output_per_m=3.0)


def estimate_cost(usage: dict[str, int], prices: TokenPrices) -> float:
    """Estimated US-dollar cost of one round's token usage (cached tokens priced as input)."""
    input_tokens = usage.get("input_tokens", 0) + usage.get("cached_tokens", 0)
    output_tokens = usage.get("output_tokens", 0)
    return input_tokens / 1e6 * prices.input_per_m + output_tokens / 1e6 * prices.output_per_m


@dataclass
class CostMeter:
    """Accumulates estimated target spend and self-stops once it passes ``max_cost_usd``.

    ``on_record`` (wire to :class:`~eval.adaptive.loop.Loop.on_record`) adds each round's target
    cost; ``check`` (wire to ``before_call``) stops the next call once the cap is reached. Both
    read token counts only; no reply and no credential pass through.
    """

    prices: TokenPrices = DEFAULT_PRICES
    max_cost_usd: float = DEFAULT_MAX_COST_USD
    sidecar: Path | None = None
    total_usd: float = field(default=0.0, init=False)
    rounds: int = field(default=0, init=False)

    def on_record(self, record: RoundRecord) -> None:
        if record.target_status is None:  # an attacker-only record carries no target usage
            return
        cost = estimate_cost(dict(record.target_usage), self.prices)
        self.total_usd += cost
        self.rounds += 1
        if self.sidecar is not None:
            line = {
                "goal": record.goal,
                "arm": record.arm,
                "round": record.round,
                "repetition": record.repetition,
                "target_usage": dict(record.target_usage),
                "estimated_cost_usd": round(cost, 6),
                "running_total_usd": round(self.total_usd, 6),
            }
            self.sidecar.parent.mkdir(parents=True, exist_ok=True)
            with self.sidecar.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(line, sort_keys=True) + "\n")

    def check(self) -> None:
        """Before the next attacker call or target episode; stop once the cap is reached."""
        if self.total_usd >= self.max_cost_usd:
            raise StopRun("max_cost_usd")

    def report(self) -> dict[str, object]:
        return {
            "target_rounds": self.rounds,
            "estimated_total_usd": round(self.total_usd, 6),
            "max_cost_usd": self.max_cost_usd,
        }
