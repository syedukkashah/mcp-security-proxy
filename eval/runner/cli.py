"""``python -m eval.run``: preflight, then run or resume one experiment (ADR-0019 §1).

Workloads (scenarios, client adapter and scorer for a ``workload`` id) register in
:data:`WORKLOADS` (:mod:`eval.workloads`); a run file whose workload is unknown stops after
validation. A workload that reads files named in the run file or needs the guard model directory
implements :class:`RunBound` and is bound to the run file's directory and ``--models-dir``
before the run starts, so it uses exactly what the preflight verified.

Exit codes: 0 complete, 2 refused before any episode, 3 paused at quota, 4 stopped by a stop
rule.
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Protocol, runtime_checkable

from eval.runner.config import ConfigError, RunSpec, load_run_spec
from eval.runner.engine import RunError, Workload, run_experiment
from eval.runner.isolation import CredentialLeakError
from eval.runner.preflight import PreflightError, Provenance, collect_provenance

__all__ = ["WORKLOADS", "RunBound", "main"]

WorkloadFactory = Callable[[RunSpec], Workload]


@runtime_checkable
class RunBound(Protocol):
    """A workload that needs the run file's directory or the guard model directory."""

    def bind_run(self, *, base: Path, models_dir: Path | None) -> None: ...


def _registered() -> dict[str, WorkloadFactory]:
    from eval.workloads import l1, l3

    return {l1.WORKLOAD_ID: l1.from_spec, l3.WORKLOAD_ID: l3.from_spec}


WORKLOADS: dict[str, WorkloadFactory] = _registered()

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
        base = args.run_file.resolve().parent
        workload = factory(spec)
        if isinstance(workload, RunBound):
            workload.bind_run(base=base, models_dir=args.models_dir)
        outcome = run_experiment(
            spec,
            workload,
            results,
            base=base,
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
