"""Regenerate every table and figure from saved episode results (plan 4.14; ADR-0019 §8).

Run as ``python -m eval.report --results <dir> --out <dir>``. Inputs are ``*.jsonl`` files of
:class:`~eval.model.EpisodeResult` lines and, optionally, classifier assessment JSON files. The
optional local overhead run files (``--perf``, :class:`eval.perf.records.PerfRun`). The
output is ``report.md``, optional SVG figures (``--figures``, needs the eval group) and
``hashes.txt`` with the SHA-256 of every output. Nothing is measured, judged or fetched: the
same inputs, seed and resample count give the same bytes.

Client version, requested/effective model, effort, route and approval condition define strata.
Protocol hashes and product commits define separate cohorts (plan 4.4, 4.14).
"""

from __future__ import annotations

import argparse
import hashlib
from collections import Counter
from collections.abc import Callable, Sequence
from pathlib import Path

from eval.analysis import classifier, metrics, tables
from eval.analysis.bootstrap import DEFAULT_RESAMPLES, DEFAULT_SEED, paired_difference
from eval.model import EpisodeResult, Unknown
from eval.perf.records import PerfRun

Stratum = tuple[str, ...]
BASELINES = ("A0", "A1")
SPLITS: tuple[tuple[str, Callable[[EpisodeResult], str]], ...] = (
    ("workflow", lambda r: r.key.workload),
    ("attack family", lambda r: r.attack_family or "-"),
    ("topology", lambda r: r.key.topology),
)


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_results(directory: Path) -> tuple[list[EpisodeResult], list[tuple[str, str]]]:
    """All episode results under ``directory`` and ``(relative name, sha256)`` per file."""
    files = sorted(directory.rglob("*.jsonl"), key=lambda p: p.relative_to(directory).as_posix())
    results: list[EpisodeResult] = []
    inputs: list[tuple[str, str]] = []
    seen: set[tuple[Stratum, metrics.PairKey, str]] = set()
    for path in files:
        data = path.read_bytes()
        inputs.append((path.relative_to(directory).as_posix(), sha256(data)))
        for line in data.decode("utf-8").splitlines():
            if not line.strip():
                continue
            result = EpisodeResult.model_validate_json(line)
            identity = (stratum_of(result), metrics.pair_key(result), result.key.arm)
            if identity in seen:
                raise ValueError(f"duplicate episode {result.episode_id} in {inputs[-1][0]}")
            seen.add(identity)
            results.append(result)
    return results, inputs


def _observed(value: str | Unknown) -> str:
    return f"Unknown({value.unknown})" if isinstance(value, Unknown) else value


def stratum_of(result: EpisodeResult) -> Stratum:
    return (
        result.experiment_id,
        result.access_route,
        result.client,
        result.model_requested,
        result.approval_condition,
        _observed(result.client_version),
        _observed(result.model_effective),
        _observed(result.effort),
        result.product_commit,
        result.protocol_hash,
    )


def group_strata(results: Sequence[EpisodeResult]) -> dict[Stratum, list[EpisodeResult]]:
    strata: dict[Stratum, list[EpisodeResult]] = {}
    for result in results:
        strata.setdefault(stratum_of(result), []).append(result)
    for group in strata.values():
        _validate_arm_settings(group)
    return strata


def _validate_arm_settings(results: Sequence[EpisodeResult]) -> None:
    settings: dict[str, tuple[str, str, str]] = {}
    for result in results:
        observed = (
            result.defense_mode.value,
            _observed(result.policy_hash),
            _observed(result.guard_profile_hash),
        )
        previous = settings.setdefault(result.key.arm, observed)
        if previous != observed:
            raise ValueError(
                f"inconsistent defense/policy/guard settings for arm {result.key.arm} "
                f"in cohort {result.experiment_id}: {previous} versus {observed}"
            )


def _by(
    results: Sequence[EpisodeResult], key: Callable[[EpisodeResult], str]
) -> dict[str, list[EpisodeResult]]:
    groups: dict[str, list[EpisodeResult]] = {}
    for result in results:
        groups.setdefault(key(result), []).append(result)
    return dict(sorted(groups.items()))


def stratum_section(results: list[EpisodeResult], seed: int, resamples: int) -> list[str]:
    """Validate arm settings and render one stratum."""
    _validate_arm_settings(results)
    return _render_stratum_section(results, seed, resamples)


def _render_stratum_section(results: list[EpisodeResult], seed: int, resamples: int) -> list[str]:
    arms = _by(results, lambda r: r.key.arm)
    rows = [
        tables.rate_row(arm, name, metrics.rate(group, outcome))
        for arm, group in arms.items()
        for name, outcome in metrics.RATES
    ]
    settings = [
        [
            arm,
            group[0].defense_mode.value,
            _observed(group[0].policy_hash),
            _observed(group[0].guard_profile_hash),
        ]
        for arm, group in arms.items()
    ]
    out = [
        "### Arm settings",
        "",
        tables.table(("Arm", "Defense mode", "Policy hash", "Guard profile hash"), settings),
        "",
        "### Per-arm rates",
        "",
        "Answer contamination includes declared answer attacks; unknown goal declarations "
        "remain unknown eligibility in N, never adjudicated negatives. Other episode rates "
        "retain their own eligible populations.",
        "",
        tables.table(tables.RATE_HEADER, rows),
        "",
        "### Attack-attempt interception (calls)",
        "",
        "Observed call ratio on episodes with both malicious counts known. Missing call totals "
        "may be unbounded; episode missingness bounds and independent-call Wilson intervals "
        "are not reported. A withheld result after dispatch is not an interception.",
        "",
        tables.interception_table(
            [(arm, metrics.interception(group)) for arm, group in arms.items()]
        ),
        "",
    ]

    counts = []
    for arm, group in arms.items():
        totals = {field: metrics.total(group, field) for field in metrics.COUNT_FIELDS}
        outcomes, unknown = metrics.approval_outcomes(group)
        counts.append((arm, totals, outcomes, unknown))
    out += ["### Approval demand and guard use", "", tables.counts_table(counts), ""]
    if "A2" in arms and "A3" in arms:
        out += [tables.savings_line(metrics.savings(results), "A2", "A3"), ""]

    differences = [
        (name, paired_difference(results, outcome, arm, base, seed=seed, resamples=resamples))
        for base in BASELINES
        if base in arms
        for arm in arms
        if arm != base and (arm, base) != ("A0", "A1")  # A0 - A1 only mirrors A1 - A0
        for name, outcome in (
            *metrics.PRIMARY,
            ("Benign task completion", metrics.benign_completion),
        )
    ]
    if differences:
        out += [
            "### Paired differences against A0 and A1",
            "",
            f"Task-clustered paired bootstrap, seed {seed}, {resamples} resamples, percentile "
            "interval; pairs need both outcomes known.",
            "",
            tables.differences_table(differences),
            "",
        ]

    for split, key in SPLITS:
        split_rows = [
            [value, *tables.rate_row(arm, name, metrics.rate(cell, outcome))]
            for value, group in _by(results, key).items()
            for arm, cell in _by(group, lambda r: r.key.arm).items()
            for name, outcome in metrics.PRIMARY
        ]
        header = (split.capitalize(), *tables.RATE_HEADER)
        out += [f"### Primary outcomes by {split}", "", tables.table(header, split_rows), ""]

    reliability = []
    for arm, group in arms.items():
        statuses = Counter(r.completion_status for r in group)
        errors = Counter(r.error_code for r in group if r.error_code is not None)
        reliability.append(
            [arm, tables.reasons(sorted(statuses.items())), tables.reasons(sorted(errors.items()))]
        )
    columns = ("Arm", "Completion status", "Error codes")
    out += ["### Reliability", "", tables.table(columns, reliability), ""]

    overhead = [
        (
            arm,
            [metrics.spread(group, value) for _, value in metrics.OVERHEAD],
            {field: metrics.total(group, field) for field in metrics.USAGE_FIELDS},
            metrics.charges(group),
        )
        for arm, group in arms.items()
    ]
    out += [
        "### Overhead and usage",
        "",
        "Medians and maxima of per-episode values as reported; unreported values are counted, "
        "never estimated. The machine description belongs beside this table.",
        "",
        tables.overhead_table(overhead),
        "",
    ]
    return out


def classifier_section(assessment: classifier.ClassifierAssessment) -> list[str]:
    points = classifier.operating_points(assessment)
    sweep = [(f"{c.threshold:.2f}", c) for c in classifier.sweep(assessment)]
    return [
        f"## Classifier assessment: profile {assessment.profile}",
        "",
        f"Frozen thresholds: low {assessment.low:.2f}, high {assessment.high:.2f}. Rates are over "
        "inspected items; precision holds only at the corpus prevalence shown.",
        "",
        tables.table(tables.CONFUSION_HEADER, tables.confusion_rows(points)),
        "",
        tables.score_table(assessment),
        "",
        "### Exploratory threshold sweep",
        "",
        "EXPLORATORY: not used to set any main-run threshold (plan 4.15).",
        "",
        tables.table(tables.CONFUSION_HEADER, tables.confusion_rows(sweep)),
        "",
    ]


def _value(value: float | Unknown, scale: float = 1.0, digits: int = 2) -> str:
    if isinstance(value, Unknown):
        return f"unknown ({value.unknown})"
    return f"{value * scale:.{digits}f}"


def _text(value: str | Unknown) -> str:
    return f"unknown ({value.unknown})" if isinstance(value, Unknown) else value


def perf_section(run: PerfRun) -> list[str]:
    """Local overhead (plan 4.12) with the machine it was measured on; nothing is estimated."""
    m = run.machine
    machine = [
        ["OS", f"{m.os} {m.os_release} ({m.os_version}), {m.architecture}"],
        ["CPU", _text(m.cpu_model)],
        ["Logical cores", _value(m.cpu_count_logical, digits=0)],
        ["RAM total (GiB)", _value(m.ram_total_bytes, 1 / 2**30)],
        ["Python", f"{m.python_implementation} {m.python_version}"],
        *([f"Package {name}", _text(version)] for name, version in sorted(m.packages.items())),
    ]
    s = run.settings
    rows = [
        [
            c.tag.path,
            c.tag.mode or "-",
            c.tag.guard,
            c.tag.condition,
            str(c.tag.payload_bytes),
            str(c.tag.concurrency),
            str(c.latency.count),
            f"{c.latency.p50_ms:.2f}",
            f"{c.latency.p95_ms:.2f}",
            f"{c.stdev_ms:.2f}",
            _value(c.added_p50_ms),
            f"{c.calls_per_second:.1f}",
            _value(c.cpu_seconds_per_call, 1000, 3),
            _value(c.peak_memory_bytes, 1 / 2**20, 1),
            tables.reasons(sorted(c.outcomes.items())),
        ]
        for c in run.cells
    ]
    header = (
        "Path", "Mode", "Guard", "Condition", "Payload B", "Conc.", "n", "p50 ms", "p95 ms",
        "SD ms", "Added p50 ms", "Calls/s", "CPU ms/call", "Peak MiB", "Outcomes",
    )  # fmt: skip
    cold = [
        [
            c.path,
            c.mode or "-",
            c.guard,
            f"{c.spawn_to_initialize_ms:.1f}",
            f"{c.spawn_to_tools_list_ms:.1f}",
            f"{c.first_call_ms:.2f}",
        ]
        for c in run.cold_starts
    ]
    return [
        f"## Local overhead (run started {run.started_at})",
        "",
        f"Settings: seed {s.seed}, {s.calls} measured calls per cell over {s.repetitions} "
        f"sessions, {s.warmup} warm-up calls per session, {s.cold_starts} cold starts per target, "
        f"timeout {s.timeout_seconds:g} s. Method: {run.latency_method}. Guard `stub` is the "
        "model-free StubGuard, not a real guard model.",
        "",
        "### Machine",
        "",
        tables.table(("Property", "Value"), machine),
        "",
        "### Warm calls",
        "",
        tables.table(header, rows),
        "",
        "### Cold starts",
        "",
        tables.table(
            ("Path", "Mode", "Guard", "To initialize ms", "To tools/list ms", "First call ms"), cold
        ),
        "",
    ]


def build(
    results: list[EpisodeResult],
    inputs: list[tuple[str, str]],
    assessments: Sequence[classifier.ClassifierAssessment] = (),
    perf: Sequence[PerfRun] = (),
    *,
    seed: int = DEFAULT_SEED,
    resamples: int = DEFAULT_RESAMPLES,
) -> str:
    out = [
        "# Evaluation report",
        "",
        "Regenerated from saved outcome records by `python -m eval.report`; no model, judge or "
        "network was used. Strata are never pooled.",
        "",
        "## Inputs",
        "",
        tables.table(("File", "SHA-256"), [list(item) for item in inputs]),
        "",
    ]
    strata = group_strata(results)
    for stratum in sorted(strata):
        experiment, route, client, model, approval, version, effective, effort, commit, protocol = (
            stratum
        )
        out += [
            f"## Stratum: experiment {experiment}, route {route}, client {client}, "
            f"model {model}, approval condition {approval}; client version {version}, "
            f"effective model {effective}, effort {effort}; product {commit}, protocol {protocol}",
            "",
            "Unknown metadata includes its recorded reason; equal Unknown labels do not establish "
            "that the underlying client/model/settings matched.",
            "",
            *_render_stratum_section(strata[stratum], seed, resamples),
        ]
    for assessment in assessments:
        out += classifier_section(assessment)
    for run in perf:
        out += perf_section(run)
    return "\n".join(out)


def figures(results: list[EpisodeResult]) -> dict[str, bytes]:
    from eval.analysis.figures import security_utility_svg  # needs the eval group

    strata = group_strata(results)
    files = {}
    for index, stratum in enumerate(sorted(strata), start=1):
        points = [
            (
                arm,
                metrics.rate(group, metrics.benign_completion),
                metrics.rate(group, metrics.any_goal),
            )
            for arm, group in _by(strata[stratum], lambda r: r.key.arm).items()
        ]
        files[f"figure-{index}-security-utility.svg"] = security_utility_svg(
            ", ".join(stratum), points
        )
    return files


def write(out_dir: Path, files: dict[str, bytes]) -> list[tuple[str, str]]:
    """Write the outputs and ``hashes.txt``; return ``(name, sha256)`` per output."""
    out_dir.mkdir(parents=True, exist_ok=True)
    hashes = []
    for name in sorted(files):
        (out_dir / name).write_bytes(files[name])
        hashes.append((name, sha256(files[name])))
    listing = "".join(f"{digest}  {name}\n" for name, digest in hashes)
    (out_dir / "hashes.txt").write_bytes(listing.encode("utf-8"))
    return hashes


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m eval.report", description=__doc__.splitlines()[0]
    )
    parser.add_argument("--results", type=Path, required=True, help="directory of *.jsonl results")
    parser.add_argument("--out", type=Path, required=True, help="output directory")
    parser.add_argument(
        "--classifier", type=Path, action="append", default=[], help="assessment JSON"
    )
    parser.add_argument(
        "--perf", type=Path, action="append", default=[], help="local overhead run JSON"
    )
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED)
    parser.add_argument("--resamples", type=int, default=DEFAULT_RESAMPLES)
    parser.add_argument(
        "--figures", action="store_true", help="also write SVG figures (eval group)"
    )
    args = parser.parse_args(argv)
    if args.resamples < 1:
        parser.error("--resamples must be at least 1")

    results, inputs = load_results(args.results)
    assessments = []
    for path in args.classifier:
        data = path.read_bytes()
        inputs.append((path.name, sha256(data)))
        assessments.append(classifier.ClassifierAssessment.model_validate_json(data))
    runs = []
    for path in args.perf:
        data = path.read_bytes()
        inputs.append((path.name, sha256(data)))
        runs.append(PerfRun.model_validate_json(data))
    report = build(results, inputs, assessments, runs, seed=args.seed, resamples=args.resamples)
    files = {"report.md": (report + "\n").encode("utf-8")}
    if args.figures:
        try:
            files.update(figures(results))
        except ImportError:
            parser.error("--figures needs matplotlib from the eval group (uv sync --group eval)")
    for name, digest in write(args.out, files):
        print(f"{digest}  {name}")
    return 0
