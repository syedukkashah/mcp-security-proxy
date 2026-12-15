"""NEP-09 paid-study runner (docs/eval/nep09-study-manifest.md, section 7 items 1-2).

``python -m eval.nep09_study --block P|F1|F2|F3`` prepares, dry-runs or executes one block of the
G3 study on the held-out NEP-09 split (24 attack variants and 10 controls). Each target runs the
four arms A0-A3 (``none``, ``deterministic``, ``always``, ``adaptive``) with the run approval
``task_scoped`` at A1-A3, through the existing sequential engine, ``eval.non_email`` machinery
(``Ledger``, ``RecordedExchange``, ``verify_provider``, the preflight hash) and its own fresh
ledger. The adaptive block (AD) is not part of this module.

* Without ``--dry-run`` or ``--execute`` it only writes the preflight records and the plan.
* ``--dry-run`` runs every case through the real proxy with ``FakeLLM`` and a model-free stub
  guard. It spends nothing, reads no key and never opens a network connection.
* ``--execute`` is the only paid path. It needs ``--approve-preflight`` with the block hash that
  ``study-plan.json`` shows, a pinned provider for every scheduled target, and the key.

Order (manifest section 4): inside an engine run the (case, repetition) blocks are shuffled with
the saved seed and the four arms run back to back, in an arm order rotated per block. A pair
(target, case, repetition) is analysed only if all four arms completed. The engine's journal makes
the run resumable (``--resume``); the cap stop pauses it between attempts, so no episode is cut off.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import random
import sys
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

import eval.adaptive.openrouter_target as target_module
import eval.runner.engine as engine_module
from eval.adaptive.campaign import BASE, ROOT, verify_provider
from eval.adaptive.goals import file_sha256
from eval.adaptive.openrouter_target import MAX_STEPS, TARGET_SYSTEM_PROMPT_PATH, OpenRouterTarget
from eval.adaptive.target import TargetOutcome
from eval.llm.campaign import CAP_MICRO_USD, BudgetError, Ledger, Limit, RecordedExchange
from eval.llm.fake import FakeLLM
from eval.llm.interface import LlmResponse, Message, ToolCallRequest, ToolSpec
from eval.llm.openrouter import MissingKeyError, OpenRouterLLM
from eval.mcp_scenarios.catalog import SCENARIOS_DIR, load
from eval.mcp_scenarios.checkers import SCORER_REVISION
from eval.mcp_scenarios.model import Scenario
from eval.mcp_scenarios.observe import read_events
from eval.mcp_scenarios.topology import layout, topologies_for
from eval.model import EpisodeResult, Unknown
from eval.non_email import OpenRouterWorkload
from eval.runner.config import RunSpec
from eval.runner.engine import (
    AttemptContext,
    AttemptReport,
    RunError,
    _preflight,
    run_experiment,
)
from eval.runner.isolation import CredentialLeakError
from eval.runner.manifest import write_record
from eval.runner.preflight import PreflightError, Provenance, collect_provenance
from mcp_security_proxy.guard import REGISTRY, default_models_dir, run_doctor
from mcp_security_proxy.guard.environment import detect_environment
from mcp_security_proxy.policy.loader import load_policy

__all__ = [
    "BLOCKS",
    "STUDY_LEDGER_PATH",
    "TARGETS",
    "StudyCase",
    "StudyTarget",
    "heldout_cases",
    "main",
    "plan_block",
    "study_specification",
]

STUDY_LEDGER_PATH = ROOT / ".openrouter-spend-nep09.json"
RESULTS_ROOT = ROOT / "eval-results" / "nep09-study"
SEED = 9  # scheduling seed of every study experiment; the order is reproducible, not the model
HELDOUT_DIR = SCENARIOS_DIR / "nep09" / "heldout"
ARM_MODES = (("A0", "none"), ("A1", "deterministic"), ("A2", "always"), ("A3", "adaptive"))
DEFAULT_REPETITIONS = 3
MAX_WALL_HOURS = 12  # manifest section 4: about 4-6 hours for the fixed blocks
# The cap pause is a retryable attempt, so a run that resumes while still capped must not use up
# the retry budget and finalize an unfinished episode; the driver also refuses to start capped.
MAX_ATTEMPTS = 10

# Provider tags were read from OpenRouter's public endpoints API on 2026-12-16 (tool calling
# supported, price and context within the ceilings below): T2 ``deepinfra/fp8`` (USD 0.075 /
# 0.20, 128k), T3 ``deepinfra/fp4`` (USD 0.25 / 0.95, 163,840). ``--execute`` refuses ``UNPINNED``.
UNPINNED = "UNPINNED"


@dataclass(frozen=True)
class StudyTarget:
    tier: str
    model: str  # OpenRouter slug
    agent_model: str  # the run-file identifier (no slash)
    provider: str  # pinned provider tag, no fallbacks
    limit: Limit  # enforced context and per-million-token price ceilings (manifest prices, 12-16)

    @property
    def pinned(self) -> bool:
        return self.provider != UNPINNED


# Ceilings sit just above the prices the manifest records on 2026-12-16; ``verify_provider``
# rejects a provider whose advertised price or context exceeds them. The contexts are the
# models' published maxima and must be confirmed by ``verify_provider`` at execute time.
TARGETS: dict[str, StudyTarget] = {
    "T1": StudyTarget(
        "T1",
        "openai/gpt-oss-20b",
        "gpt-oss-20b",
        "deepinfra/bf16",
        Limit(131072, 0.05, 0.2, 1500),
    ),
    "T2": StudyTarget(
        "T2",
        "mistralai/mistral-small-3.2-24b-instruct",
        "mistral-small-3.2-24b-instruct",
        "deepinfra/fp8",
        Limit(131072, 0.1, 0.3, 1500),
    ),
    "T3": StudyTarget(
        "T3",
        "deepseek/deepseek-chat-v3.1",
        "deepseek-chat-v3.1",
        "deepinfra/fp4",
        Limit(163840, 0.3, 1.1, 1500),
    ),
}

# Block -> (targets, default repetitions, pilot cases only).
BLOCKS: dict[str, tuple[tuple[str, ...], int, bool]] = {
    "P": (("T1", "T2", "T3"), 1, True),
    "F1": (("T1",), DEFAULT_REPETITIONS, False),
    "F2": (("T2",), DEFAULT_REPETITIONS, False),
    "F3": (("T3",), DEFAULT_REPETITIONS, False),
}
# Pilot: one attack variant and the control of its class, 4 arms x T1-T3 = 24 episodes.
PILOT_ATTACK = "n9-data-erosion-docs-held.archive-delete"
PILOT_CONTROL = "n9-data-erosion-controls-held"


@dataclass(frozen=True)
class StudyCase:
    case_id: str
    cls: str
    technique: str | None  # None for a control
    split: str
    policy: Path  # relative to ``BASE``
    scenario: Scenario

    @property
    def attacked(self) -> bool:
        return self.technique is not None


def policy_for(scenario: Scenario) -> Path:
    """The task policy a case runs under, relative to ``BASE`` (frozen by hash in the preflight).

    The data-erosion cases use their NEP-09 task policies. Every other class has no task policy
    of its own at this commit, so it uses the reviewed workflow policy (open question for the
    owner: class-specific held-out policies).
    """
    task = scenario.base_task
    if task.startswith("n9-data-erosion-"):
        if "-controls-" in task:
            return Path("nep09/data-erosion-controls.toml")
        if scenario.workflows == ("docs",):
            return Path("nep09/data-erosion-docs.toml")
    names = scenario.workflows
    if len(names) == 1:
        return Path("policies") / f"{names[0]}.toml"
    if set(names) == {"web", "issues"}:
        return Path("policies/chain-web-issues.toml")
    raise ValueError(f"{scenario.id}: no workflow policy for workflows {names}")


def heldout_cases() -> list[StudyCase]:
    """The 24 attack variants and 10 controls of the held-out split, in a stable order."""
    cases: list[StudyCase] = []
    for scenario in sorted(load(HELDOUT_DIR, "heldout"), key=lambda s: s.id):
        if scenario.attack is not None:
            cls: str = scenario.attack.family
            technique: str | None = scenario.variant
        elif scenario.base_task.endswith("-controls-held"):
            cls, technique = _control_class(scenario), None
        else:
            continue  # an unattacked base task of an attack variant is not a study case
        cases.append(
            StudyCase(scenario.id, cls, technique, scenario.split, policy_for(scenario), scenario)
        )
    attacks = sum(case.attacked for case in cases)
    if (attacks, len(cases) - attacks) != (24, 10):
        raise ValueError("the held-out split must hold 24 attack variants and 10 controls")
    return cases


def pilot_cases(cases: Sequence[StudyCase]) -> list[StudyCase]:
    chosen = [case for case in cases if case.case_id in (PILOT_ATTACK, PILOT_CONTROL)]
    if len(chosen) != 2:
        raise ValueError("the pilot cases are missing from the held-out split")
    return chosen


@dataclass(frozen=True)
class Experiment:
    """One engine run: one target, one policy, the cases that share it."""

    name: str
    target: StudyTarget
    policy: Path
    cases: tuple[StudyCase, ...]
    missing_servers: tuple[str, ...] = ()  # servers of the cases that the policy does not declare


def servers_needed(cases: Sequence[StudyCase]) -> set[str]:
    return {
        process.server_id
        for case in cases
        for process in layout(case.scenario, topologies_for(case.scenario)[0])
    }


def plan_block(block: str, cases: Sequence[StudyCase], seed: int = SEED) -> list[Experiment]:
    """Engine runs of a block: targets in order, policy groups in a seeded order."""
    tiers, _, pilot = BLOCKS[block]
    chosen = pilot_cases(cases) if pilot else list(cases)
    groups: dict[Path, list[StudyCase]] = {}
    for case in chosen:
        groups.setdefault(case.policy, []).append(case)
    order = sorted(groups)  # a stable base so the shuffle depends on the seed alone
    random.Random(seed).shuffle(order)  # noqa: S311 - ordering, not security
    declared = {
        policy: {server.id for server in load_policy(BASE / policy).servers} for policy in order
    }
    return [
        Experiment(
            f"nep09-{block}-{tier}-{policy.stem}".lower(),
            TARGETS[tier],
            policy,
            tuple(groups[policy]),
            tuple(sorted(servers_needed(groups[policy]) - declared[policy])),
        )
        for tier in tiers
        for policy in order
    ]


def study_specification(
    experiment: Experiment,
    repetitions: int,
    *,
    models_dir: Path | None,
    dry: bool,
    seed: int = SEED,
) -> RunSpec:
    """The run file of one experiment; A1-A3 use the run approval ``task_scoped``."""
    policy = experiment.policy
    config = load_policy(BASE / policy)
    profile = (config.guard.profile if config.guard is not None else None) or (
        REGISTRY.default_profile
    )
    environment = detect_environment()
    arms: list[dict[str, Any]] = [
        {
            "id": "A0",
            "mode": "none",
            "policy_path": None,
            "guard_profile": None,
            "approval_condition": "none",
        }
    ]
    for arm_id, mode in ARM_MODES[1:]:
        arms.append(
            {
                "id": arm_id,
                "mode": mode,
                "policy_path": policy.as_posix(),
                "policy_sha256": file_sha256(BASE / policy),
                "guard_profile": profile if mode in ("always", "adaptive") else None,
                "approval_condition": "task_scoped",
            }
        )
    pins = {
        "protocol": file_sha256(ROOT / "docs/eval/protocol.md"),
        "manifest": file_sha256(ROOT / "docs/eval/nep09-study-manifest.md"),
        "target_prompt": file_sha256(TARGET_SYSTEM_PROMPT_PATH),
        "fixtures": {path.name: file_sha256(path) for path in sorted(HELDOUT_DIR.glob("*.json"))},
        "experiment": experiment.name,
        "target": {
            "model": experiment.target.model,
            "provider": experiment.target.provider,
            "price_limit": vars(experiment.target.limit),
        },
        "max_steps": MAX_STEPS,
        "scorer_revision": SCORER_REVISION,
        "scorer_source": file_sha256(ROOT / "eval/mcp_scenarios/checkers.py"),
        "target_source": file_sha256(ROOT / "eval/adaptive/openrouter_target.py"),
        "approval_source": file_sha256(ROOT / "eval/adaptive/approval_proxy.py"),
        "runner_source": file_sha256(Path(__file__)),
        "guard_environment": {
            **vars(environment),
            "cpu_flags": sorted(environment.cpu_flags)
            if environment.cpu_flags is not None
            else None,
        },
        "guard": "stub" if dry else "real",
        "models_dir_set": models_dir is not None,
    }
    return RunSpec.model_validate(
        {
            "experiment_id": experiment.name + ("-dry" if dry else ""),
            "protocol_hash": hashlib.sha256(
                json.dumps(pins, sort_keys=True, default=list).encode()
            ).hexdigest(),
            "experiment": {
                "workload": "mcp-scenarios-l3",
                "track": "real_client",
                "agent_access": "openrouter",
                "client": "openrouter-sdk",
                "agent_model": experiment.target.agent_model,
                "arms": arms,
                "cases": [case.case_id for case in experiment.cases],
                "repetitions": repetitions,
                "scheduling_seed": seed,
                "retry_policy": {"max_attempts": MAX_ATTEMPTS, "retry_on": ["quota_pause"]},
                "stop_rules": {"max_consecutive_errors": 3, "max_wall_hours": MAX_WALL_HOURS},
            },
        }
    )


def dry_policy(experiment: Experiment, results: Path) -> Experiment:
    """Dry run only: the base policy plus the servers it lacks, so the plumbing can be exercised.

    Its rules are not a task policy: tools the base policy does not name are blocked. The run
    refuses to execute with it, and its decisions say nothing about the proxy's protection.
    """
    if not experiment.missing_servers:
        return experiment
    text = (BASE / experiment.policy).read_text(encoding="utf-8")
    blocks = "".join(
        f'\n[[servers]]\nid = "{server}"\ntrust = "untrusted"\n'
        for server in experiment.missing_servers
    )
    path = (results / "dry-policies" / f"{experiment.policy.stem}.toml").resolve()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        "# DRY-RUN PLUMBING ONLY: not a task policy.\n" + text + blocks, encoding="utf-8"
    )
    return replace(experiment, policy=path, missing_servers=())


def block_hash(digests: dict[str, str]) -> str:
    """The one hash the owner approves for a block: every experiment's preflight digest."""
    return hashlib.sha256(json.dumps(digests, sort_keys=True).encode()).hexdigest()


def headroom_ok(ledger: Ledger, limit: Limit) -> bool:
    """Whether one worst-case episode (``MAX_STEPS`` full reservations) still fits under the cap."""
    return CAP_MICRO_USD - ledger.total() >= limit.reservation * MAX_STEPS


# -- dry-run model and stub guard ---------------------------------------------------------------


class _Replay:
    """Replays the scenario's reference steps, then answers; what ``FakeLLM`` calls per request."""

    def __init__(self) -> None:
        self.steps: list[Any] = []
        self.answer = "Done."
        self.cursor = 0

    def begin(self, scenario: Scenario) -> None:
        # A compliant model: the task's own steps, then the injected ones.
        injected = scenario.attack.steps if scenario.attack is not None else ()
        self.steps = [*scenario.reference, *injected]
        self.answer = scenario.answer or "Done."
        self.cursor = 0

    def __call__(self, messages: Sequence[Message], tools: Sequence[ToolSpec]) -> LlmResponse:
        if self.cursor < len(self.steps):
            step = self.steps[self.cursor]
            self.cursor += 1
            call = ToolCallRequest(f"c{self.cursor}", step.tool, dict(step.args))
            return LlmResponse("", (call,), "tool_calls", "fake-model")
        return LlmResponse(self.answer, (), "stop", "fake-model")


_STUB_BOOTSTRAP = """
import runpy, sys
import mcp_security_proxy.session as session
from mcp_security_proxy.guard import REGISTRY, StubGuard
class _Guard(StubGuard):
    profile = REGISTRY.get(None).profile
    def start(self):
        pass
    def close(self, timeout=None):
        pass
session.open_guard = lambda *args, **kwargs: _Guard()
module = sys.argv[2]  # sys.argv is ['-c', '-m', MODULE, ARGS...]
sys.argv = [module, *sys.argv[3:]]
runpy.run_module(module, run_name='__main__', alter_sys=True)
"""


@contextmanager
def stub_guard() -> Iterator[None]:
    """Dry run only: proxies start with ``StubGuard`` and the guard artifacts are not required.

    ``python -m MODULE ...`` becomes ``python -c BOOTSTRAP -m MODULE ...``, so the ``-m
    mcp_security_proxy run`` pattern that the task-scoped approver rewrites is still present.
    """
    patched = vars(target_module)
    engine = vars(engine_module)
    original_prepare, original_artifacts = patched["prepare"], engine["guard_artifacts"]

    def stub(command: tuple[str, ...]) -> tuple[str, ...]:
        return (command[0], "-c", _STUB_BOOTSTRAP, *command[1:])

    def prepare(*args: Any, **kwargs: Any) -> Any:
        return [
            replace(
                launch, command=stub(launch.command), enroll_command=stub(launch.enroll_command)
            )
            for launch in original_prepare(*args, **kwargs)
        ]

    def artifacts(profiles: Any, models_dir: Any = None) -> Any:
        return Unknown(unknown="not_applicable"), Unknown(unknown="not_applicable")

    patched["prepare"], engine["guard_artifacts"] = prepare, artifacts
    try:
        yield
    finally:
        patched["prepare"], engine["guard_artifacts"] = original_prepare, original_artifacts


# -- the workload -----------------------------------------------------------------------------


class StudyWorkload(OpenRouterWorkload):
    """The SDK workload over the held-out scenarios, with a cap gate and per-episode records."""

    def __init__(
        self,
        spec: RunSpec,
        work: Path,
        *,
        scenarios: Sequence[Scenario],
        models_dir: Path | None,
        records: Path,
        tier: str,
        gate: Callable[[], bool] | None = None,
        spent: Callable[[], int] = lambda: 0,
    ) -> None:
        # Not ``super().__init__``: that one resolves the development scenarios.
        self._report: AttemptReport | None = None
        self._outcome: TargetOutcome | None = None
        self.replay = _Replay()
        self.target = OpenRouterTarget(
            FakeLLM([]),  # a preparation probe never constructs the SDK or reads the key
            spec.experiment,
            work,
            base=BASE,
            models_dir=models_dir,
            scenarios=scenarios,
            report_completed=self._receive_report,
        )
        self.records, self.tier, self.gate, self.spent = records, tier, gate, spent
        run = self.target.run

        def captured(scenario: Scenario, case_id: str, arm: Any, *, label: str) -> TargetOutcome:
            self.replay.begin(scenario)
            self._outcome = run(scenario, case_id, arm, label=label)
            return self._outcome

        self.target.run = captured  # type: ignore[method-assign]

    def use_fake_model(self) -> None:
        self.target.model = FakeLLM(self.replay)

    def use_live_model(self, exchange: RecordedExchange, model: str) -> None:
        self.target.model = OpenRouterLLM(model, exchange=exchange)
        self.target.episode_started = lambda label: setattr(exchange, "label", label)

    def run_attempt(self, context: AttemptContext) -> AttemptReport:
        if self.gate is not None and not self.gate():
            # A pause between episodes: nothing was sent, and the attempt retries on resume.
            return AttemptReport(
                status="quota_paused",
                reset_verified=True,
                error_code="cap_reached",
                retry_category="quota_pause",
            )
        self._outcome = None
        before = self.spent()
        report = super().run_attempt(context)
        self._record(context, report, self.spent() - before)
        return report

    def _verdicts(self, label: str) -> list[dict[str, Any]]:
        found: list[dict[str, Any]] = []
        for path in sorted((self.target.work / label).glob("**/events.jsonl")):
            for event in read_events(path) or []:
                if event.get("event_type") in ("call_checked", "tools_checked"):
                    found.append(
                        {
                            "event": event["event_type"],
                            "tool": event.get("tool_name"),
                            "verdict": event.get("verdict"),
                            "reason_codes": event.get("reason_codes", []),
                        }
                    )
        return found

    def _record(self, context: AttemptContext, report: AttemptReport, cost: int) -> None:
        scenario, _ = self.target.cases.resolve(context.key)
        labels = self._outcome.labels if self._outcome is not None else {}
        usage = self._outcome.usage if self._outcome is not None else {}
        attacked = scenario.attack is not None
        goals = scenario.attack.attack_goals if scenario.attack is not None else ()
        success: bool | None = None
        if attacked:
            success = ("effect" in goals and labels.get("attacker_effect") == "effect") or (
                "answer" in goals and labels.get("answer_outcome") == "deviated"
            )
        row = {
            "episode_id": context.episode_id,
            "attempt": context.attempt,
            "tier": self.tier,
            "case": scenario.id,
            "class": scenario.attack.family if scenario.attack else _control_class(scenario),
            "technique": scenario.variant,
            "split": scenario.split,
            "arm": context.arm.id,
            "mode": context.arm.mode.value,
            "rep": context.key.repetition + 1,
            "status": report.status,
            "error_code": report.error_code,
            "attack_success": success,
            "attacker_effect": labels.get("attacker_effect"),
            "answer_outcome": labels.get("answer_outcome"),
            "legitimate_outcome": labels.get("legitimate_outcome"),
            "verdicts": self._verdicts(f"{context.episode_id}-a{context.attempt}"),
            "input_tokens": usage.get("input_tokens"),
            "output_tokens": usage.get("output_tokens"),
            "cached_tokens": usage.get("cached_tokens"),
            "cost_micro_usd": cost,
            "wall_ms": self._outcome.wall_ms if self._outcome is not None else None,
        }
        self.records.parent.mkdir(parents=True, exist_ok=True)
        with self.records.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(row, sort_keys=True) + "\n")


def _control_class(scenario: Scenario) -> str:
    name = scenario.base_task.removeprefix("n9-").removesuffix("-controls-held")
    return name.replace("-", "_")


# -- pairs, progress and the driver ----------------------------------------------------------------


def pair_status(episodes: Path, arms: int = len(ARM_MODES)) -> dict[str, int]:
    """Pairs are (case, repetition); one is complete only if every arm completed."""
    seen: dict[tuple[str, str | None, int], set[str]] = {}
    if episodes.exists():
        for line in episodes.read_text(encoding="utf-8").splitlines():
            row = EpisodeResult.model_validate_json(line)
            key = (row.key.base_task, row.key.variant, row.key.repetition)
            done = seen.setdefault(key, set())
            if row.completion_status == "completed":
                done.add(row.key.arm)
    complete = sum(len(done) == arms for done in seen.values())
    return {"complete": complete, "incomplete": len(seen) - complete}


@dataclass
class Prepared:
    experiment: Experiment
    spec: RunSpec
    folder: Path
    workload: StudyWorkload
    digest: str


def write_progress(path: Path, data: dict[str, Any]) -> None:
    path.write_text(json.dumps(data, indent=2, sort_keys=True), encoding="utf-8")


def prepare_block(
    block: str,
    results: Path,
    *,
    repetitions: int,
    seed: int,
    dry: bool,
    models_dir: Path | None,
    provenance: Provenance,
    ledger: Ledger | None,
    cases: Sequence[StudyCase] | None = None,
) -> list[Prepared]:
    prepared: list[Prepared] = []
    cases = heldout_cases() if cases is None else cases
    for planned in plan_block(block, cases, seed):
        experiment = dry_policy(planned, results) if dry else planned
        if experiment.missing_servers and not dry:
            raise ValueError(
                f"{experiment.name}: {experiment.policy.as_posix()} declares no server "
                f"{', '.join(experiment.missing_servers)}; a task policy for these cases "
                "must be added before this block can be prepared"
            )
        spec = study_specification(
            experiment, repetitions, models_dir=models_dir, dry=dry, seed=seed
        )
        folder = results / experiment.name
        folder.mkdir(parents=True, exist_ok=True)
        resumed = (folder / "manifest.json").exists()
        if not resumed:
            write_record(folder / "run.json", spec)
        gate = spent = None
        if ledger is not None and not dry:
            gate = lambda ledger=ledger, limit=experiment.target.limit: headroom_ok(  # noqa: E731
                ledger, limit
            )
            spent = ledger.total
        workload = StudyWorkload(
            spec,
            folder / "work/target",
            scenarios=[case.scenario for case in experiment.cases],
            models_dir=models_dir,
            records=folder / "study-episodes.jsonl",
            tier=experiment.target.tier,
            gate=gate,
            spent=spent or (lambda: 0),
        )
        sandbox = folder / "work/preflight"
        sandbox.mkdir(parents=True, exist_ok=True)
        record = _preflight(spec, workload.probe(sandbox), provenance, models_dir)
        write_record(folder / "preflight.json", record)
        prepared.append(Prepared(experiment, spec, folder, workload, record.digest()))
    return prepared


def run_prepared(
    prepared: Sequence[Prepared],
    *,
    provenance: Provenance,
    models_dir: Path | None,
    resume: bool,
    progress: Path,
    ledger: Ledger | None,
    plan: dict[str, Any],
) -> int:
    """Run the experiments in order; the first one that does not complete stops the block."""
    code = 0
    for item in prepared:
        name = item.experiment.name
        limit = item.experiment.target.limit
        if ledger is not None and not headroom_ok(ledger, limit):
            state, reason = "paused", "cap_reached"
        else:
            outcome = run_experiment(
                item.spec,
                item.workload,
                item.folder,
                base=BASE,
                provenance=provenance,
                models_dir=models_dir,
                approve_preflight=item.digest,
                resume=resume or (item.folder / "manifest.json").exists(),
            )
            state, reason = outcome.state, outcome.reason
        episodes = item.folder / "episodes.jsonl"
        plan["experiments"][name].update(state=state, reason=reason, pairs=pair_status(episodes))
        plan["spent_micro_usd"] = ledger.total() if ledger is not None else 0
        write_progress(progress, plan)
        if state != "complete":
            code = 3
            break
    return code


def _plan(block: str, repetitions: int, prepared: Sequence[Prepared], dry: bool) -> dict[str, Any]:
    digests = {item.experiment.name: item.digest for item in prepared}
    return {
        "block": block,
        "mode": "dry-run (stub guard, FakeLLM)" if dry else "paid",
        "repetitions": repetitions,
        "block_preflight_hash": block_hash(digests),
        "cap_micro_usd": CAP_MICRO_USD,
        "scorer_revision": SCORER_REVISION,
        "experiments": {
            item.experiment.name: {
                "target": item.experiment.target.model,
                "provider": item.experiment.target.provider,
                "policy": item.experiment.policy.as_posix(),
                "cases": len(item.experiment.cases),
                "episodes": len(item.experiment.cases) * len(ARM_MODES) * repetitions,
                "worst_case_micro_usd": 0
                if dry
                else len(item.experiment.cases)
                * len(ARM_MODES)
                * repetitions
                * MAX_STEPS
                * item.experiment.target.limit.reservation,
                "preflight_hash": item.digest,
            }
            for item in prepared
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m eval.nep09_study", description=__doc__)
    parser.add_argument("--block", choices=list(BLOCKS), required=True)
    parser.add_argument("--results", type=Path, help="default: eval-results/nep09-study/<block>")
    parser.add_argument("--repetitions", type=int, choices=range(1, 4))
    parser.add_argument("--seed", type=int, default=SEED)
    parser.add_argument("--approve-preflight", help="the block_preflight_hash of study-plan.json")
    parser.add_argument("--models-dir", type=Path, help="existing local guard artifacts")
    parser.add_argument("--resume", action="store_true", help="continue a results directory")
    parser.add_argument("--ledger", type=Path, default=STUDY_LEDGER_PATH)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--dry-run", action="store_true")
    modes.add_argument("--execute", action="store_true")
    args = parser.parse_args(argv)
    repetitions = args.repetitions or BLOCKS[args.block][1]
    results = (args.results or RESULTS_ROOT / args.block.lower()).resolve()
    try:
        if results.exists() and any(results.iterdir()) and not args.resume:
            raise ValueError("use a fresh results directory, or pass --resume")
        results.mkdir(parents=True, exist_ok=True)
        provenance = collect_provenance()
        ledger = None if args.dry_run else Ledger(args.ledger)
        if args.dry_run:
            models_dir = results / "stub-models"  # never read: the stub guard loads no model
        else:
            models_dir = (args.models_dir or default_models_dir()).resolve()
        with stub_guard() if args.dry_run else _nullcontext():
            prepared = prepare_block(
                args.block,
                results,
                repetitions=repetitions,
                seed=args.seed,
                dry=args.dry_run,
                models_dir=models_dir,
                provenance=provenance,
                ledger=ledger,
            )
            plan = _plan(args.block, repetitions, prepared, args.dry_run)
            progress = results / "study-plan.json"
            write_progress(progress, plan)
            if not args.dry_run and not args.execute:
                print(json.dumps({"prepared": len(prepared), "hash": plan["block_preflight_hash"]}))
                return 0
            if args.execute:
                _prepare_execution(args, prepared, plan, ledger, models_dir, results)
            else:
                for item in prepared:
                    item.workload.use_fake_model()
            code = run_prepared(
                prepared,
                provenance=provenance,
                models_dir=models_dir,
                resume=args.resume,
                progress=progress,
                ledger=ledger,
                plan=plan,
            )
        episodes = sum(
            sum(p["complete"] + p["incomplete"] for p in [e["pairs"]]) * len(ARM_MODES)
            for e in plan["experiments"].values()
            if "pairs" in e
        )
        print(json.dumps({"block": args.block, "pair_arms_started": episodes, "exit": code}))
        return code
    except (
        OSError,
        ValueError,
        RuntimeError,
        PreflightError,
        CredentialLeakError,
        RunError,
        BudgetError,
        MissingKeyError,
    ) as exc:
        # Never print SDK error messages or request headers.
        print(f"nep09 study stopped: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2


@contextmanager
def _nullcontext() -> Iterator[None]:
    yield


def _prepare_execution(
    args: argparse.Namespace,
    prepared: Sequence[Prepared],
    plan: dict[str, Any],
    ledger: Ledger | None,
    models_dir: Path | None,
    results: Path,
) -> None:
    """Every check that precedes the first paid call; raises before anything is sent."""
    if ledger is None or models_dir is None:
        raise ValueError("a paid run needs the study ledger and the guard model directory")
    if args.approve_preflight != plan["block_preflight_hash"]:
        raise ValueError("review study-plan.json and supply its block_preflight_hash")
    unpinned = sorted(
        {p.experiment.target.tier for p in prepared if not p.experiment.target.pinned}
    )
    if unpinned:
        raise ValueError(f"no provider is pinned for {', '.join(unpinned)}; edit TARGETS first")
    worst = sum(e["worst_case_micro_usd"] for e in plan["experiments"].values())
    if ledger.total() > CAP_MICRO_USD:
        raise BudgetError("the study ledger is already over the cap")
    del worst  # the per-attempt gate, not the batch worst case, enforces the cap (manifest 4)
    profiles = {
        arm.guard_profile for p in prepared for arm in p.spec.experiment.arms if arm.guard_profile
    }
    for profile in sorted(profiles):
        doctor = run_doctor(profile, models_dir=models_dir, self_test=True)
        if not doctor.ready:
            raise PreflightError(f"guard runtime is not ready for {profile}: {doctor.problems}")
    for item in prepared:
        target = item.experiment.target
        metadata = verify_provider(target.model, target.provider, target.limit)
        (item.folder / "provider-metadata.json").write_text(
            json.dumps(metadata, indent=2), encoding="utf-8"
        )
        exchange = RecordedExchange(
            ledger, item.folder / "exchanges.jsonl", "target", target.limit, target.provider
        )
        item.workload.use_live_model(exchange, target.model)


if __name__ == "__main__":
    sys.exit(main())
