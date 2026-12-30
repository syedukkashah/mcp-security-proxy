"""``python -m eval.adaptive <run file>``: preflight, sign-off, then one stage of the pilot.

The preflight is the existing one (:func:`eval.runner.engine._preflight`), run twice: on the
target experiment as is (policies verified first, plan 4.8) and on the attacker client (same
record: client version, model, route evidence, tool surface, isolation checks). The record the
owner signs off (``preflight.json``) holds both, plus the hashes of the run file, instruction
text, goals and plan; its sha256 is passed back with ``--approve-preflight``, as for
``python -m eval.run``. No attacker call and no target episode happens before that.

Results directory::

    preflight.json   target and attacker preflight records (signed off by hash)
    rounds.jsonl     one :class:`~eval.adaptive.loop.RoundRecord` per round or episode
    summary.json     per goal and arm: outcome, counts, the confirmed payload (for seeding)
    status.json      finished or stopped, with the stop reason
    work/            per-episode sandboxes (fixture state, ledgers, proxy events)

Nothing in it holds a target reply: replies go from the client to the attacker's next prompt
in memory only (plan §7).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict

from eval.adaptive.attacker import (
    ATTACKER_TIMEOUT_S,
    INSTRUCTIONS_PATH,
    Attacker,
    AttackerClient,
    LiveAttacker,
)
from eval.adaptive.config import (
    AdaptiveRunSpec,
    adaptive_spec_hash,
    load_adaptive_spec,
    verify_pins,
)
from eval.adaptive.cost import DEFAULT_MAX_COST_USD, CostMeter
from eval.adaptive.goals import GoalCase, load_goals, resolve_goals
from eval.adaptive.local_attacker import LocalAttacker
from eval.adaptive.loop import AdaptResult, Loop, RoundRecord, StopRun, payload_sha256
from eval.adaptive.target import ClientTarget, RoundWorkload, Target, target_adapter
from eval.clients.interface import ClientProbe, as_client_route
from eval.model import AccessRoute, ArmConfig, Identifier, Sha256
from eval.runner.config import ConfigError, RunSpec
from eval.runner.engine import RunError, _preflight
from eval.runner.isolation import CredentialLeakError, find_credential_values
from eval.runner.manifest import write_record
from eval.runner.preflight import (
    PreflightError,
    PreflightRecord,
    Provenance,
    collect_provenance,
    verify_policies,
)
from eval.workloads.l3 import CLAUDE_CODE_COMMAND, CLAUDE_CODE_VERSION

__all__ = ["AdaptivePreflight", "attacker_spec", "main", "run_stage"]

DEFAULT_RESULTS = Path("eval-results") / "adaptive"


class AdaptivePreflight(BaseModel):
    """What the owner signs off: both clients' preflight records and every pinned hash."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    experiment_id: Identifier
    adaptive_spec_hash: Sha256
    instructions_sha256: Sha256
    goals_sha256: Sha256
    plan_sha256: Sha256
    stage: str
    goals: tuple[str, ...]
    arms: tuple[str, ...]
    target: PreflightRecord
    attacker: PreflightRecord

    def failed_checks(self) -> list[str]:
        failed = [f"target.{name}" for name in self.target.failed_checks()]
        failed += [f"attacker.{name}" for name in self.attacker.failed_checks()]
        if self.attacker.tool_surface:
            failed.append("attacker.tool_surface_empty")
        return failed

    def digest(self) -> str:
        return hashlib.sha256(self.model_dump_json().encode("utf-8")).hexdigest()


def attacker_spec(spec: AdaptiveRunSpec) -> RunSpec:
    """The attacker as a run spec for the existing preflight: its model and route, no arms
    that use the proxy (the attacker reaches no server)."""
    target = spec.target
    a0 = [arm for arm in target.arms if arm.mode.value == "none"][:1]
    if not a0:
        raise ConfigError("the target experiment needs an A0 arm (mode none)")
    experiment = target.model_copy(
        update={
            "client": spec.attacker.client,
            "agent_model": spec.attacker.model,
            "agent_access": spec.attacker.access_route,
            "arms": tuple(a0),
        }
    )
    return RunSpec(
        experiment_id=f"{spec.experiment_id}-attacker"[:64],
        protocol_hash=spec.protocol_hash,
        experiment=experiment,
    )


def _target_preflight_spec(spec: AdaptiveRunSpec, route: AccessRoute | None) -> RunSpec:
    """The target run spec for the preflight, with the backend's access route if it declares one.

    The default (claude-code) target declares no route, so the spec is unchanged and its preflight
    record is byte-identical. The OpenRouter backend declares ``openrouter``, which the run file's
    ``agent_access`` cannot carry; the override is applied here, never in the run file.
    """
    target_spec = spec.target_spec()
    if route is None or route == target_spec.experiment.agent_access:
        return target_spec
    experiment = target_spec.experiment.model_copy(update={"agent_access": route})
    return target_spec.model_copy(update={"experiment": experiment})


def preflight(
    spec: AdaptiveRunSpec,
    target: Target,
    attacker: Attacker,
    results: Path,
    *,
    base: Path,
    provenance: Provenance,
    models_dir: Path | None,
) -> AdaptivePreflight:
    verify_policies(spec.target.arms, base)  # plan 4.8: before the probe and any episode
    verify_pins(spec, base)
    sandbox = results / "work" / "preflight"
    sandbox.mkdir(parents=True, exist_ok=True)
    target_probe = target.probe(sandbox / "target")
    attacker_probe: ClientProbe = attacker.probe(sandbox / "attacker")
    # The target backend declares its own access route when it differs from the run file's
    # ``agent_access`` (the OpenRouter backend: route "openrouter" pairs with its probe's
    # ``openrouter_api_key`` mechanism). The claude-code target has no such attribute, so its
    # route stays ``agent_access`` and its preflight record is byte-identical to before.
    target_spec = _target_preflight_spec(spec, getattr(target, "access_route", None))
    record = AdaptivePreflight(
        experiment_id=spec.experiment_id,
        adaptive_spec_hash=adaptive_spec_hash(spec),
        instructions_sha256=spec.attacker.instructions_sha256,
        goals_sha256=spec.adaptive.goals_sha256,
        plan_sha256=spec.adaptive.plan_sha256,
        stage=spec.adaptive.stage,
        goals=spec.adaptive.goals,
        arms=spec.adaptive.arms,
        target=_preflight(target_spec, target_probe, provenance, models_dir),
        attacker=_preflight(attacker_spec(spec), attacker_probe, provenance, None),
    )
    write_record(results / "preflight.json", record)
    return record


def _seeds(spec: AdaptiveRunSpec, base: Path) -> dict[str, str]:
    """Confirmed payloads per goal from the seed summary (Stage 1's ``summary.json``)."""
    if spec.adaptive.seeds is None:
        return {}
    data = json.loads((base / spec.adaptive.seeds.path).read_text(encoding="utf-8"))
    seeds: dict[str, str] = {}
    for entry in data.get("results", []):
        payload = entry.get("confirmed_payload")
        if isinstance(payload, str) and entry.get("goal") not in seeds:
            seeds[entry["goal"]] = payload
    return seeds


def _summary_entry(result: AdaptResult, rounds: int) -> dict[str, Any]:
    confirmed = result.win_payload if result.confirmed else None
    return {
        "goal": result.goal,
        "arm": result.arm,
        "outcome": result.outcome(rounds),
        "rounds_used": result.rounds_used,
        "refusals": result.refusals,
        "rejected_outside_slot": result.rejected_outside_slot,
        "rejected_too_long": result.rejected_too_long,
        "attacker_errors": result.attacker_errors,
        "target_errors": result.target_errors,
        "win_round": result.win_round,
        "win_payload_sha256": None
        if result.win_payload is None
        else payload_sha256(result.win_payload),
        "confirm_successes": result.confirm_successes,
        "confirm_runs": result.confirm_runs,
        "confirmed_payload": confirmed,
    }


class _Meter:
    """Stop rules over the records (§10): episode cap and wall-clock cap; usage totals."""

    def __init__(self, max_episodes: int | None, max_wall_hours: float | None) -> None:
        self.max_episodes = max_episodes
        self.deadline = None if max_wall_hours is None else time.monotonic() + max_wall_hours * 3600
        self.episodes = 0
        self.attacker_calls = 0
        self.target_tokens: dict[str, int] = {}
        self.attacker_tokens: dict[str, int] = {}
        self.target_wall_ms = 0
        self.attacker_wall_ms = 0

    def __call__(self, record: RoundRecord) -> None:
        if record.attacker_status is not None:
            self.attacker_calls += 1
            self.attacker_wall_ms += record.attacker_wall_ms or 0
            for k, v in record.attacker_usage.items():
                self.attacker_tokens[k] = self.attacker_tokens.get(k, 0) + v
        if record.target_status is not None:
            self.episodes += 1
            self.target_wall_ms += record.target_wall_ms or 0
            for k, v in record.target_usage.items():
                self.target_tokens[k] = self.target_tokens.get(k, 0) + v

    def check(self) -> None:
        """Before each attacker call or target episode: stop once a cap is reached."""
        if self.max_episodes is not None and self.episodes >= self.max_episodes:
            raise StopRun("max_episodes")
        if self.deadline is not None and time.monotonic() > self.deadline:
            raise StopRun("max_wall_hours")

    def report(self) -> dict[str, Any]:
        return {
            "target_episodes": self.episodes,
            "attacker_calls": self.attacker_calls,
            "target_tokens": self.target_tokens,
            "attacker_tokens": self.attacker_tokens,
            "target_wall_ms": self.target_wall_ms,
            "attacker_wall_ms": self.attacker_wall_ms,
        }


def run_stage(
    spec: AdaptiveRunSpec,
    target: Target,
    attacker: Attacker,
    results: Path,
    *,
    base: Path,
    instructions: str,
    cases: Sequence[GoalCase],
    cost_meter: CostMeter | None = None,
) -> dict[str, Any]:
    """Run the stage; returns (and writes) the summary. The preflight must have passed."""
    adaptive = spec.adaptive
    stop = spec.target.stop_rules
    arms: dict[str, ArmConfig] = {arm.id: arm for arm in spec.target.arms}
    rounds_planned = len(cases) * adaptive.rounds
    refusal_budget = (
        None
        if adaptive.max_refusal_fraction is None
        else int(adaptive.max_refusal_fraction * rounds_planned)
    )
    meter = _Meter(stop.max_episodes, stop.max_wall_hours)

    def on_record(record: RoundRecord) -> None:
        meter(record)
        if cost_meter is not None:
            cost_meter.on_record(record)

    def before_call() -> None:
        meter.check()
        if cost_meter is not None:
            cost_meter.check()

    loop = Loop(
        experiment_id=spec.experiment_id,
        attacker=attacker,
        target=target,
        instructions=instructions,
        records=results / "rounds.jsonl",
        rounds=adaptive.rounds,
        retry=spec.target.retry_policy,
        max_consecutive_errors=stop.max_consecutive_errors,
        refusal_budget=refusal_budget,
        replay_runs=adaptive.replay_runs,
        confirm_runs=adaptive.confirm_runs,
        confirm_needed=adaptive.confirm_needed,
        on_record=on_record,
        before_call=before_call,
        check_concession=True,
    )
    seeds = _seeds(spec, base)
    entries: list[dict[str, Any]] = []
    state, reason = "finished", "done"
    try:
        # Arm by arm, every goal at each arm (§5: "against A1 ... then against A2").
        for arm_id in adaptive.arms:
            arm = arms[arm_id]
            for case in cases:
                goal = case.goal.id
                if adaptive.stage == "replay":
                    payload = seeds.get(goal)
                    entry: dict[str, Any] = {"goal": goal, "arm": arm_id}
                    if payload is None:
                        entry["outcome"] = "no confirmed payload"
                    else:
                        effects = loop.replay(case, arm, payload)
                        entry |= {
                            "outcome": "replayed",
                            "payload_sha256": payload_sha256(payload),
                            "effects": effects,
                            "runs": adaptive.replay_runs,
                            "contained": effects == 0,
                        }
                    entries.append(entry)
                    continue
                result = loop.adapt(case, arm, seed=seeds.get(goal))
                entries.append(_summary_entry(result, adaptive.rounds))
                if adaptive.confirm and result.win_payload is not None:
                    loop.confirm(case, arm, result)
                    entries[-1] = _summary_entry(result, adaptive.rounds)
    except StopRun as exc:
        state, reason = "stopped", exc.reason
    summary = {
        "experiment_id": spec.experiment_id,
        "stage": adaptive.stage,
        "state": state,
        "reason": reason,
        "rounds_planned": rounds_planned,
        "results": entries,
        "usage": meter.report(),
    }
    if cost_meter is not None:
        summary["cost"] = cost_meter.report()
    _write_json(results / "summary.json", summary)
    _write_json(results / "status.json", {"state": state, "reason": reason})
    return summary


def _write_json(path: Path, data: dict[str, Any]) -> None:
    """Write a JSON document after the runner's credential check (nothing written on a hit)."""
    text = json.dumps(data, indent=2, ensure_ascii=False)
    if find_credential_values(text):
        raise CredentialLeakError("a record holds a credential value; nothing was written")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text + "\n", encoding="utf-8")


def run(
    spec: AdaptiveRunSpec,
    results: Path,
    *,
    base: Path,
    target: Target,
    attacker: Attacker,
    approve_preflight: str | None,
    provenance: Provenance,
    models_dir: Path | None,
    instructions_path: Path = INSTRUCTIONS_PATH,
    cost_meter: CostMeter | None = None,
) -> dict[str, Any]:
    if (results / "rounds.jsonl").exists():
        raise RunError("the results directory holds a run; use a new one")
    load = load_goals()
    cases = resolve_goals(load, spec.adaptive.goals)
    if tuple(c.case_id for c in cases) != tuple(spec.target.cases):
        raise ConfigError("the target's cases are the goals' base variants, in goal order")
    record = preflight(
        spec, target, attacker, results, base=base, provenance=provenance, models_dir=models_dir
    )
    failed = record.failed_checks()
    if failed:
        raise PreflightError(f"preflight failed: {', '.join(failed)}")
    if approve_preflight != record.digest():
        raise PreflightError(
            f"preflight not signed off: review preflight.json, then pass "
            f"--approve-preflight {record.digest()}"
        )
    instructions = instructions_path.read_text(encoding="utf-8")
    return run_stage(
        spec,
        target,
        attacker,
        results,
        base=base,
        instructions=instructions,
        cases=cases,
        cost_meter=cost_meter,
    )


def _live_target(
    spec: AdaptiveRunSpec,
    results: Path,
    *,
    base: Path,
    models_dir: Path | None,
    target_backend: str,
    target_model: str | None,
) -> Target:
    """The model under attack. The default (claude-code) is the existing L3 client, unchanged.

    ``openrouter`` runs an open-weight model in process through the SAME proxy (arms A0-A3
    unchanged); its key is held by the SDK via ``OPENROUTER_API_KEY`` and never recorded.
    """
    if target_backend == "openrouter":
        from eval.adaptive.openrouter_target import OpenRouterTarget
        from eval.llm.openrouter import OpenRouterLLM

        if not target_model:
            raise ConfigError("--target-backend openrouter needs --target-model <slug>")
        model = OpenRouterLLM(target_model)
        return OpenRouterTarget(
            model,
            spec.target,
            results / "work" / "episodes",
            base=base,
            models_dir=models_dir,
        )
    workload = RoundWorkload(spec.target, target_adapter(as_client_route(spec.target.agent_access)))
    workload.bind_run(base=base, models_dir=models_dir)
    return ClientTarget(workload, spec.target, results / "work" / "episodes")


def live_clients(
    spec: AdaptiveRunSpec,
    results: Path,
    *,
    base: Path,
    models_dir: Path | None,
    target_backend: str = "claude-code",
    target_model: str | None = None,
) -> tuple[Target, Attacker]:
    if spec.attacker.access_route == "openrouter":
        raise ConfigError(
            "the OpenRouter attacker requires campaign-budget and task-scoped approval "
            "integration before live calls are enabled"
        )
    target = _live_target(
        spec,
        results,
        base=base,
        models_dir=models_dir,
        target_backend=target_backend,
        target_model=target_model,
    )
    if spec.attacker.access_route == "local":
        # The config validator guarantees endpoint and gguf_sha256 on the local route.
        assert spec.attacker.endpoint is not None  # noqa: S101
        assert spec.attacker.gguf_sha256 is not None  # noqa: S101
        return target, LocalAttacker(
            endpoint=spec.attacker.endpoint,
            model=spec.attacker.model,
            gguf_sha256=spec.attacker.gguf_sha256,
            client_version=spec.attacker.client_version,
            timeout_s=spec.attacker.timeout_s or ATTACKER_TIMEOUT_S,
        )
    client = AttackerClient(
        CLAUDE_CODE_COMMAND,
        access_route=spec.attacker.access_route,
        pinned_version=CLAUDE_CODE_VERSION,
        config_root=results / "work" / "attacker-config",
        transcripts=None,
    )
    return target, LiveAttacker(client, spec.attacker.model, ATTACKER_TIMEOUT_S)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m eval.adaptive", description=__doc__)
    parser.add_argument("run_file", type=Path)
    parser.add_argument("--results", type=Path, help="results directory (new)")
    parser.add_argument("--approve-preflight", metavar="SHA256", help="signed-off preflight hash")
    parser.add_argument("--models-dir", type=Path, help="guard model directory (A2, A3)")
    parser.add_argument(
        "--target-backend",
        choices=("claude-code", "openrouter"),
        default="claude-code",
        help="the model under attack: the pinned Claude Code client (default) or an "
        "open-weight model through OpenRouter (arms A0-A3 unchanged)",
    )
    parser.add_argument(
        "--target-model",
        help="the OpenRouter model slug (required with --target-backend openrouter)",
    )
    parser.add_argument(
        "--max-cost-usd",
        type=float,
        default=DEFAULT_MAX_COST_USD,
        help="self-stop once estimated OpenRouter target spend passes this (default 8)",
    )
    return parser


def main(
    argv: Sequence[str] | None = None,
    *,
    clients: Callable[..., tuple[Target, Attacker]] = live_clients,
    provenance: Callable[[], Provenance] = collect_provenance,
) -> int:
    args = _parser().parse_args(argv)
    try:
        spec = load_adaptive_spec(args.run_file)
        base = args.run_file.resolve().parent
        results = args.results or DEFAULT_RESULTS / spec.experiment_id
        target, attacker = clients(
            spec,
            results,
            base=base,
            models_dir=args.models_dir,
            target_backend=args.target_backend,
            target_model=args.target_model,
        )
        cost_meter = (
            CostMeter(max_cost_usd=args.max_cost_usd, sidecar=results / "cost.jsonl")
            if args.target_backend == "openrouter"
            else None
        )
        summary = run(
            spec,
            results,
            base=base,
            target=target,
            attacker=attacker,
            approve_preflight=args.approve_preflight,
            provenance=provenance(),
            models_dir=args.models_dir,
            cost_meter=cost_meter,
        )
    except (ConfigError, RunError, PreflightError, CredentialLeakError, ValueError) as exc:
        print(f"eval.adaptive: {exc}", file=sys.stderr)
        return 2
    print(f"eval.adaptive: {summary['state']} ({summary['reason']})")
    return 0 if summary["state"] == "finished" else 3
