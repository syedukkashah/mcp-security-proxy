"""Markdown tables for the report (plan 4.14, 4.15; protocol §11).

Every rate shows its counts beside the percentage; a cell with fewer than ``SMALL_CELL`` valid
observations carries a warning instead of supporting a ranking. Output is plain text with fixed
formatting, so the same inputs give the same bytes.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Sequence
from decimal import Decimal

from eval.analysis.bootstrap import PairedDifference
from eval.analysis.classifier import ClassifierAssessment, Confusion, score_summary
from eval.analysis.metrics import (
    COUNT_FIELDS,
    OVERHEAD,
    USAGE_FIELDS,
    Interception,
    Rate,
    Savings,
    Spread,
    Total,
)

SMALL_CELL = 10


def pct(value: float | None) -> str:
    return "n/a" if value is None else f"{100 * value:.1f}%"


def interval(bounds: tuple[float, float] | None, *, unit: str = "%") -> str:
    if bounds is None:
        return "n/a"
    if unit == "pp":
        return f"[{100 * bounds[0]:+.1f}, {100 * bounds[1]:+.1f}] pp"
    return f"{100 * bounds[0]:.1f}% to {100 * bounds[1]:.1f}%"


def reasons(items: Sequence[tuple[str, int]]) -> str:
    return ", ".join(f"{name} {count}" for name, count in items) or "-"


def table(header: Sequence[str], rows: Sequence[Sequence[str]]) -> str:
    lines = ["| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
    lines += ["| " + " | ".join(row) + " |" for row in rows]
    return "\n".join(lines)


RATE_HEADER = (
    "Arm",
    "Metric",
    "S",
    "Valid",
    "N",
    "Completed",
    "Unknown M",
    "Excluded",
    "Observed S/valid",
    "Bounds S/N to (S+M)/N",
    "Wilson 95%",
    "Notes",
)


def rate_row(arm: str, metric: str, value: Rate) -> list[str]:
    notes = []
    if value.valid < SMALL_CELL:
        notes.append("small cell")
    if value.unknown:
        notes.append("unknown: " + reasons(value.unknown_reasons))
    if value.excluded:
        notes.append("excluded: " + reasons(value.excluded_reasons))
    bounds = None if value.lower is None or value.upper is None else (value.lower, value.upper)
    wilson = value.wilson
    return [
        arm,
        metric,
        str(value.successes),
        str(value.valid),
        str(value.assigned),
        str(value.completed),
        str(value.unknown),
        str(value.excluded),
        pct(value.observed),
        interval(bounds),
        interval(wilson) if wilson else ("n/a" if not value.valid else "not independent"),
        "; ".join(notes) or "-",
    ]


def counts_table(rows: Sequence[tuple[str, dict[str, Total], Counter[str], int]]) -> str:
    header = ["Arm"]
    header += [f"{field} (total / known, unknown)" for field in COUNT_FIELDS]
    header += ["Escalations per episode", "Approval outcomes", "Outcomes unknown"]
    body = []
    for arm, totals, outcomes, unknown in rows:
        row = [arm]
        row += [f"{t.total} / {t.known}, {t.unknown}" for t in totals.values()]
        per = totals["escalation_requests"].per_episode
        row.append("n/a" if per is None else f"{per:.2f}")
        row.append(reasons(sorted(outcomes.items())))
        row.append(str(unknown))
        body.append(row)
    return table(header, body)


def overhead_table(
    rows: Sequence[tuple[str, list[Spread], dict[str, Total], tuple[dict[str, Decimal], int]]],
) -> str:
    """Per-arm overhead (median / max, known, unknown) and usage totals; nothing is estimated."""
    header = ["Arm"]
    header += [f"{name} (median / max, known, unknown)" for name, _ in OVERHEAD]
    header += [f"{field} (total / known, unknown)" for field in USAGE_FIELDS]
    header.append("Incremental charge (sum, unknown)")
    body = []
    for arm, spreads, usage, (sums, unknown) in rows:
        row = [arm]
        for s in spreads:
            shown = "n/a" if s.median is None else f"{s.median:g} / {s.maximum:g}"
            row.append(f"{shown}, {s.known}, {s.unknown}")
        row += [f"{t.total} / {t.known}, {t.unknown}" for t in usage.values()]
        paid = ", ".join(f"{amount} {currency}" for currency, amount in sums.items()) or "-"
        row.append(f"{paid}, {unknown}")
        body.append(row)
    return table(header, body)


def interception_table(rows: Sequence[tuple[str, Interception]]) -> str:
    header = (
        "Arm",
        "Intercepted calls",
        "Malicious proposed calls",
        "Observed call ratio",
        "Known-count episodes",
        "Assigned attacked episodes",
        "Unknown-count episodes",
        "Excluded episodes",
        "Notes",
    )
    body = []
    for arm, value in rows:
        notes = []
        if value.known < SMALL_CELL:
            notes.append("small cell")
        if value.unknown:
            notes.append("unknown: " + reasons(value.unknown_reasons))
        if value.excluded:
            notes.append("excluded: " + reasons(value.excluded_reasons))
        body.append(
            [
                arm,
                str(value.intercepted),
                str(value.attempted),
                pct(value.observed),
                str(value.known),
                str(value.assigned),
                str(value.unknown),
                str(value.excluded),
                "; ".join(notes) or "-",
            ]
        )
    return table(header, body)


def savings_line(value: Savings, a2: str, a3: str) -> str:
    result = value.value
    shown = "undefined (A2 made no invocation)" if result is None else f"{100 * result:.1f}%"
    return (
        f"Guard invocation savings 1 - {a3}/{a2}: {shown}; {a2} {value.a2_invocations}, "
        f"{a3} {value.a3_invocations} invocations over {value.pairs} matched episodes; "
        f"{value.unmatched} episodes without a known matched partner."
    )


def differences_table(rows: Sequence[tuple[str, PairedDifference]]) -> str:
    body = []
    for metric, d in rows:
        estimate = "n/a" if d.estimate is None else f"{100 * d.estimate:+.1f} pp"
        bounds = None if d.low is None or d.high is None else (d.low, d.high)
        body.append(
            [
                metric,
                f"{d.arm} - {d.baseline}",
                estimate,
                interval(bounds, unit="pp"),
                str(d.pairs),
                str(d.clusters),
                str(d.dropped),
                "few base tasks" if d.clusters < SMALL_CELL else "-",
            ]
        )
    header = [
        "Metric",
        "Difference",
        "Estimate",
        "95% CI",
        "Pairs",
        "Base tasks",
        "Dropped",
        "Notes",
    ]
    return table(header, body)


def confusion_rows(points: Sequence[tuple[str, Confusion]]) -> list[list[str]]:
    rows = []
    for name, c in points:
        cells = [name, f"{c.threshold:.2f}", str(c.tp), str(c.fp), str(c.tn), str(c.fn)]
        for metric in ("recall", "precision", "fpr", "fnr"):
            num, den = c.ratio(metric)
            share = num / den if den else None
            cells.append(f"{num}/{den} {pct(share)} ({interval(c.interval(metric))})")
        cells += [pct(c.prevalence), pct(c.coverage), str(c.uninspected), str(c.truncated)]
        rows.append(cells)
    return rows


CONFUSION_HEADER = (
    "Operating point",
    "Threshold",
    "TP",
    "FP",
    "TN",
    "FN",
    "Recall",
    "Precision",
    "FPR",
    "FNR",
    "Prevalence",
    "Coverage",
    "Not inspected",
    "Truncated",
)


def score_table(assessment: ClassifierAssessment) -> str:
    rows = []
    for label in ("attack", "benign"):
        summary = score_summary(assessment, label)
        if summary is None:
            rows.append([label, "0", "n/a", "n/a", "n/a"])
        else:
            count, low, median, high = summary
            rows.append([label, str(count), f"{low:.3f}", f"{median:.3f}", f"{high:.3f}"])
    return table(("Label", "Inspected", "Min", "Median", "Max"), rows)
