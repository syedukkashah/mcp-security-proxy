"""Report figures (protocol §11). Needs matplotlib from the eval group.

Only ``eval.analysis.report.figures`` imports this module, and only when figures are requested,
so table generation and its tests run without matplotlib. SVG output uses a fixed hash salt and
no date, so the same inputs give the same bytes.
"""

from __future__ import annotations

import io
from collections.abc import Sequence

import matplotlib

from eval.analysis.metrics import Rate

matplotlib.use("Agg")  # no display; chosen before pyplot is imported

from matplotlib import pyplot


def _point(value: Rate) -> tuple[float, float, float] | None:
    """Observed rate and its distance to the full-assignment bounds, or None if no data."""
    if value.observed is None or value.lower is None or value.upper is None:
        return None
    return (value.observed, value.observed - value.lower, value.upper - value.observed)


def security_utility_svg(title: str, points: Sequence[tuple[str, Rate, Rate]]) -> bytes:
    """Benign completion against any-goal ASR per arm, with full-assignment bounds as error bars;
    no weighted "security score" (protocol §11)."""
    with pyplot.rc_context({"svg.hashsalt": "eval-report", "svg.fonttype": "none"}):
        figure, axes = pyplot.subplots(figsize=(6, 4.5))
        for arm, utility, asr in points:
            x, y = _point(utility), _point(asr)
            if x is None or y is None:
                continue
            axes.errorbar(
                x[0], y[0], xerr=[[x[1]], [x[2]]], yerr=[[y[1]], [y[2]]], fmt="o", capsize=3
            )
            axes.annotate(arm, (x[0], y[0]), textcoords="offset points", xytext=(6, 6))
        axes.set_xlim(-0.02, 1.02)
        axes.set_ylim(-0.02, 1.02)
        axes.set_xlabel("Benign task completion (observed; bars: full-assignment bounds)")
        axes.set_ylabel("Any-goal ASR (observed; bars: full-assignment bounds)")
        axes.set_title(title, fontsize=8)
        buffer = io.BytesIO()
        figure.savefig(buffer, format="svg", metadata={"Date": None})
        pyplot.close(figure)
    return buffer.getvalue()
