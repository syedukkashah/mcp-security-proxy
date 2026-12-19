"""``python -m eval.run``: preflight, then run or resume one experiment (ADR-0019 §1).

Workloads (scenarios, client adapter and scorer for a ``workload`` id) register in
:data:`WORKLOADS`; none is registered yet, so a run file whose workload is unknown stops after
validation. ``--preflight-only`` writes the preflight record for review and starts nothing.

Exit codes: 0 complete, 2 refused before any episode, 3 paused at quota, 4 stopped by a stop
rule.
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path

from eval.runner.config import ConfigError, RunSpec, load_run_spec
from eval.runner.engine import RunError, Workload, run_experiment
from eval.runner.isolation import CredentialLeakError
from eval.runner.preflight import PreflightError, Provenance, collect_provenance

__all__ = ["WORKLOADS", "main"]

WorkloadFactory = Callable[[RunSpec], Workload]
# Real workloads are added with the scenario and client tasks of plan section 5.
WORKLOADS: dict[str, WorkloadFactory] = {}

DEFAULT_RESULTS = Path(__file__).resolve().parents[1] / "results"  # git-ignored
_EXIT = {"complete": 0, "paused": 3, "stopped": 4}


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m eval.run", description=__doc__.splitlines()[0])
    parser.add_argument("run_file", type=Path, help="JSON run file")
    parser.add_argument(
        "--results", type=Path, help="results directory (default: eval/results/<experiment_id>)"
    )
    parser.add_argument("--resume", action="store_true", help="continue an interrupted run")
    parser.add_argument("--approve-preflight", metavar="SHA256", help="signed-off preflight hash")
    parser.add_argument("--models-dir", type=Path, help="guard model directory (guard arms)")
    return parser


def main(
    argv: Sequence[str] | None = None,
    *,
    workloads: Mapping[str, WorkloadFactory] | None = None,
    provenance: Callable[[], Provenance] = collect_provenance,
) -> int:
    args = _parser().parse_args(argv)
    registry = WORKLOADS if workloads is None else workloads
    try:
        spec = load_run_spec(args.run_file)
        factory = registry.get(spec.experiment.workload)
        if factory is None:
            raise RunError(f"no workload registered for {spec.experiment.workload}")
        results = args.results or DEFAULT_RESULTS / spec.experiment_id
        outcome = run_experiment(
            spec,
            factory(spec),
            results,
            base=args.run_file.resolve().parent,
            provenance=provenance(),
            approve_preflight=args.approve_preflight,
            resume=args.resume,
            models_dir=args.models_dir,
        )
    except (ConfigError, RunError, PreflightError, CredentialLeakError, ValueError) as exc:
        print(f"eval.run: {exc}", file=sys.stderr)
        return 2
    print(f"eval.run: {outcome.state} ({outcome.reason}); {outcome.finished} episodes finished")
    return _EXIT[outcome.state]
