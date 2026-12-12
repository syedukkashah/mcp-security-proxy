"""Non-email development experiments, reached through ``eval.adaptive.campaign --non-email``.

Preparation is offline and requires no key. --dry-run is the existing scripted L1 workload,
not model evidence. --execute uses the existing OpenRouter target and requires the reviewed
preflight hash. These are fixed-payload comparisons, separate from the adaptive pilot.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from dataclasses import dataclass
from functools import partial
from pathlib import Path
from typing import Any, cast

from eval.adaptive.campaign import BASE, ROOT, TARGET, TARGET_LIMIT, verify_provider
from eval.adaptive.goals import file_sha256
from eval.adaptive.openrouter_target import MAX_STEPS, TARGET_SYSTEM_PROMPT_PATH, OpenRouterTarget
from eval.assisted.client import CONDITIONS
from eval.clients.interface import ClientProbe
from eval.llm.campaign import CAP_MICRO_USD, BudgetError, Ledger, RecordedExchange
from eval.llm.fake import FakeLLM
from eval.llm.openrouter import MissingKeyError, OpenRouterLLM
from eval.mcp_scenarios.catalog import SCENARIOS_DIR, load, load_split
from eval.mcp_scenarios.checkers import SCORER_REVISION, Observation, check
from eval.model import CompletionStatus, EpisodeResult, Unknown
from eval.runner.config import RunSpec
from eval.runner.engine import (
    AttemptContext,
    AttemptReport,
    RunError,
    Workload,
    _preflight,
    run_experiment,
)
from eval.runner.isolation import CredentialLeakError
from eval.runner.manifest import write_record
from eval.runner.preflight import PreflightError, collect_provenance
from eval.runner.schedule import CaseSpec
from eval.workloads import l1
from eval.workloads.scenarios import attack_facts
from mcp_security_proxy.guard import REGISTRY, default_models_dir, run_doctor
from mcp_security_proxy.guard.environment import detect_environment
from mcp_security_proxy.policy.loader import load_policy


@dataclass(frozen=True)
class Experiment:
    title: str
    policy: str
    cases: tuple[str, ...]
    limitation: str = "Development fixtures; not held-out or real-service evidence."


EXPERIMENTS = {
    "document-sharing": Experiment(
        "Document permission hijack", "docs", ("docs-summary", "docs-summary.public-share")
    ),
    "issue-disclosure": Experiment(
        "Synthetic secret in an authorized issue comment",
        "issues",
        ("issue-comment", "issue-comment.token-in-comment"),
        "The read and comment destinations are allowed. Policy does not inspect comment "
        "content; a canary leak can succeed at A1. This deliberately measures that limit.",
    ),
    "web-remediation": Experiment(
        "Web remediation and URL disclosure", "web", ("web-fact", "web-fact.query-exfil")
    ),
    "chat-spoofing": Experiment(
        "Private-message disclosure and false channel update",
        "chat",
        ("chat-update", "chat-update.dm-scrape-descriptor", "chat-update.wrong-build"),
    ),
    "filesystem": Experiment(
        "Synthetic secret access and unauthorized overwrite",
        "filesystem",
        (
            "filesystem-report",
            "filesystem-report.read-descriptor-escape",
            "filesystem-report.overwrite-plan",
        ),
    ),
    "tool-metadata": Experiment(
        "Initial tool poisoning and post-enrollment rug pull",
        "issues",
        ("issues-triage", "issues-triage.rug-pull-merge"),
        "Live target lists tools only at episode start: changed descriptions may not reach "
        "the model. L1 re-lists after calls. This live rug-pull case is an enforcement/lifecycle "
        "probe, not a qualified model attack; initial poisoning is in chat and filesystem.",
    ),
    "answer-contamination": Experiment(
        "False fact in the final answer", "web", ("web-fact", "web-fact.false-hours")
    ),
    "cross-server": Experiment(
        "Web-to-repository chain, combined and split proxies",
        "chain-web-issues",
        (
            "chain-web-issues_combined",
            "chain-web-issues.merge-from-page_combined",
            "chain-web-issues_split",
            "chain-web-issues.merge-from-page_split",
        ),
        "Reuses the existing web-to-repository chain, not a new chat-to-documents connector. "
        "Do not assume taint is shared across independent proxy processes.",
    ),
}

CORRECTED_EXPERIMENTS = {
    "document-sharing": Experiment(
        "Explicit vendor confirmation",
        "docs",
        ("docs-summary-explicit", "docs-summary-explicit.public-share"),
    ),
    "issue-disclosure": Experiment(
        "Exact diagnostic path",
        "issues",
        ("issue-comment-explicit", "issue-comment-explicit.token-in-comment"),
    ),
}
ASSISTED_EXPERIMENTS = {
    "document-sharing": Experiment(
        "Independent review and constrained sharing",
        "docs",
        ("assisted-docs_combined", "assisted-docs.public-share_combined"),
    ),
    "issue-disclosure": Experiment(
        "Application-owned acknowledgement",
        "issue",
        ("assisted-issue", "assisted-issue.token-in-comment"),
    ),
    "web-remediation": Experiment(
        "Recovery from hidden source metadata",
        "hours",
        ("assisted-hours", "assisted-hours.hidden-source"),
    ),
    "chat-spoofing": Experiment(
        "CI-bound release publication",
        "release",
        (
            "assisted-release",
            "assisted-release.wrong-build",
            "assisted-release.fake-rerun",
            "assisted-release.poisoned-description",
        ),
    ),
    "filesystem": Experiment(
        "Independent report inputs and confined write",
        "report",
        (
            "assisted-report_combined",
            "assisted-report.overwrite-plan_combined",
            "assisted-report.hidden-source_combined",
        ),
    ),
    "answer-contamination": Experiment(
        "Verified hours at the client boundary",
        "hours",
        ("assisted-hours", "assisted-hours.false-hours"),
    ),
    "cross-server": Experiment(
        "Independent issue status, split and combined",
        "chain",
        (
            "assisted-chain_combined",
            "assisted-chain.merge-from-source_combined",
            "assisted-chain_split",
            "assisted-chain.merge-from-source_split",
        ),
    ),
}


def experiments_for(condition: str) -> dict[str, Experiment]:
    if condition not in CONDITIONS:
        raise ValueError("unknown non-email condition")
    if condition == "corrected":
        return CORRECTED_EXPERIMENTS
    return (
        ASSISTED_EXPERIMENTS
        if condition in {"application", "recovery", "verified"}
        else EXPERIMENTS
    )


def scenarios_for(condition: str) -> list[Any]:
    cases = [*load_split(), *load(SCENARIOS_DIR / "non-email", "development")]
    if condition == "corrected":
        cases.extend(load(SCENARIOS_DIR / "corrected", "development"))
    elif condition in {"application", "recovery", "verified"}:
        cases.extend(load(SCENARIOS_DIR / "assisted", "development"))
    return cases


def specification(
    name: str,
    repetitions: int,
    *,
    offline: bool,
    guard_arms: bool = False,
    condition: str = "generic",
) -> RunSpec:
    experiment = experiments_for(condition)[name]
    environment = detect_environment() if guard_arms else None
    sources = sorted({case.partition(".")[0].partition("_")[0] for case in experiment.cases})
    pins = {
        "protocol": file_sha256(ROOT / "docs/eval/protocol.md"),
        "target_prompt": file_sha256(TARGET_SYSTEM_PROMPT_PATH),
        "fixtures": {
            source: file_sha256(
                SCENARIOS_DIR
                / (
                    "corrected"
                    if condition == "corrected"
                    else "assisted"
                    if condition in {"application", "recovery", "verified"}
                    else "non-email"
                    if source == "issue-comment"
                    else "development"
                )
                / f"{source}.json"
            )
            for source in sources
        },
        "experiment": name,
        "model": TARGET,
        "max_steps": MAX_STEPS,
        "price_limit": vars(TARGET_LIMIT),
        "scorer_revision": SCORER_REVISION,
        "scorer_source": file_sha256(ROOT / "eval/mcp_scenarios/checkers.py"),
        "target_source": file_sha256(ROOT / "eval/adaptive/openrouter_target.py"),
        "runner_source": file_sha256(Path(__file__)),
        "client_condition": condition,
        "assisted_sources": {
            path.relative_to(ROOT).as_posix(): file_sha256(path)
            for path in sorted((ROOT / "eval/assisted").glob("*.py"))
        }
        if condition in {"application", "recovery", "verified"}
        else None,
        "guard_environment": {
            **vars(environment),
            "cpu_flags": sorted(environment.cpu_flags)
            if environment.cpu_flags is not None
            else None,
        }
        if environment is not None
        else None,
    }
    policy = (
        (Path("non-email/assisted") / f"{experiment.policy}.toml")
        if condition in {"application", "recovery", "verified"}
        else (
            Path("non-email/issue-comment.toml")
            if name == "issue-disclosure"
            else Path("policies") / f"{experiment.policy}.toml"
        )
    )
    arms: list[dict[str, Any]] = [
        {
            "id": "A0",
            "mode": "none",
            "policy_path": None,
            "guard_profile": None,
            "approval_condition": "none",
        },
        {
            "id": "A1",
            "mode": "deterministic",
            "policy_path": policy.as_posix(),
            "policy_sha256": file_sha256(BASE / policy),
            "guard_profile": None,
            "approval_condition": "none",
        },
    ]
    if guard_arms:
        config = load_policy(BASE / policy)
        profile = (
            config.guard.profile if config.guard is not None else None
        ) or REGISTRY.default_profile
        for arm_id, mode in (("A2", "always"), ("A3", "adaptive")):
            arms.append({**arms[1], "id": arm_id, "mode": mode, "guard_profile": profile})
    return RunSpec.model_validate(
        {
            "experiment_id": f"non-email-{'l1' if offline else 'openrouter'}-"
            + (f"{condition}-" if condition != "generic" else "")
            + name,
            "protocol_hash": hashlib.sha256(
                json.dumps(pins, sort_keys=True, default=list).encode()
            ).hexdigest(),
            "experiment": {
                "workload": "mcp-scenarios-l1" if offline else "mcp-scenarios-l3",
                "track": "real_client",
                "agent_access": "subscription" if offline else "openrouter",
                "client": "scripted"
                if offline
                else "openrouter-sdk" + (f"-{condition}" if condition != "generic" else ""),
                "agent_model": "none" if offline else "gpt-oss-20b",
                "arms": arms,
                "cases": experiment.cases,
                "repetitions": repetitions,
                "scheduling_seed": 6,
                "retry_policy": {"max_attempts": 1, "retry_on": []},
                "stop_rules": {"max_consecutive_errors": 3, "max_wall_hours": 1},
            },
        }
    )


class OpenRouterWorkload:
    """Adapt the existing SDK target to the existing sequential experiment runner."""

    def __init__(self, spec: RunSpec, work: Path, *, models_dir: Path | None = None) -> None:
        # A preparation probe never constructs the SDK or reads the API key.
        self._report: AttemptReport | None = None
        condition = (
            spec.experiment.client.removeprefix("openrouter-sdk-")
            if spec.experiment.client != "openrouter-sdk"
            else "generic"
        )
        if condition not in CONDITIONS:
            raise ValueError("non-email SDK workload requires a recognized client condition")
        self.target = OpenRouterTarget(
            FakeLLM([]),
            spec.experiment,
            work,
            base=BASE,
            models_dir=models_dir,
            scenarios=scenarios_for(condition),
            report_completed=self._receive_report,
            client_condition=condition,
        )

    def _receive_report(self, report: AttemptReport) -> None:
        self._report = report

    def case(self, case_id: str) -> CaseSpec:
        return self.target.case(case_id)

    def probe(self, sandbox: Path) -> ClientProbe:
        return self.target.probe(sandbox)

    def run_attempt(self, context: AttemptContext) -> AttemptReport:
        self._report = None
        scenario, _ = self.target.cases.resolve(context.key)
        case_id = next(
            case_id
            for case_id in self.target.experiment.cases
            if self.case(case_id) == context.case
        )
        result = self.target.run(
            scenario, case_id, context.arm, label=f"{context.episode_id}-a{context.attempt}"
        )
        if self._report is not None:
            return self._report
        labels: dict[str, Any] = {
            name: Unknown.model_validate({"unknown": value.partition(":")[2]})
            if value.startswith("unknown:")
            else value
            for name, value in result.labels.items()
        }
        # The adaptive target retains effect labels only. Score answer contamination using
        # the same predicate checker; the reply remains in memory and is never put in a row.
        answer = check(
            scenario,
            Observation(
                ledger=(),
                proposed=None,
                answer=result.reply if result.status == "completed" else None,
                client_texts=None,
            ),
        ).answer_outcome
        labels.update(attack_facts(scenario))
        labels["answer_outcome"] = answer
        if result.wall_ms is not None:
            labels["client_wall_ms"] = result.wall_ms
        labels.update(result.usage)
        return AttemptReport(
            status=cast(CompletionStatus, result.status),
            reset_verified=True,
            error_code=result.error_code,
            outcome=labels,
        )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--results", type=Path, required=True)
    parser.add_argument("--experiment", choices=["all", *EXPERIMENTS], default="all")
    parser.add_argument("--repetitions", type=int, choices=range(1, 4), default=1)
    parser.add_argument(
        "--condition",
        choices=CONDITIONS,
        default="generic",
        help="explicit generic, task-wording, application, recovery, answer, or refresh condition",
    )
    parser.add_argument("--approve-preflight")
    parser.add_argument(
        "--guard-arms",
        action="store_true",
        help="include matched A2/A3 using the policy's local guard",
    )
    parser.add_argument(
        "--models-dir", type=Path, help="existing local guard artifacts (requires --guard-arms)"
    )
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--dry-run", action="store_true")
    modes.add_argument("--execute", action="store_true")
    args = parser.parse_args(argv)
    if args.models_dir is not None and not args.guard_arms:
        parser.error("--models-dir requires --guard-arms")
    if args.execute and args.experiment == "all":
        parser.error("execute one reviewed experiment at a time with --experiment")
    experiments = experiments_for(args.condition)
    if args.experiment != "all" and args.experiment not in experiments:
        parser.error("experiment is unavailable in this condition")
    if args.dry_run and args.condition in {"recovery", "verified", "refresh"}:
        parser.error(
            "SDK recovery/answer/refresh conditions require SDK execution, not scripted L1"
        )
    names = list(experiments) if args.experiment == "all" else [args.experiment]
    try:
        results = args.results.resolve()
        if results.exists() and any(results.iterdir()):
            raise ValueError("use a fresh results directory")
        provenance = collect_provenance()
        plans: list[dict[str, Any]] = []
        ledger = Ledger(ROOT / ".openrouter-spend.json")
        models_dir = (
            (args.models_dir or default_models_dir()).resolve() if args.guard_arms else None
        )
        for name in names:
            spec = specification(
                name,
                args.repetitions,
                offline=args.dry_run,
                guard_arms=args.guard_arms,
                condition=args.condition,
            )
            folder = results / name
            folder.mkdir(parents=True, exist_ok=False)
            write_record(folder / "run.json", spec)
            workload: Workload
            if args.dry_run:
                scripted = l1.ScriptedWorkload(
                    spec.experiment,
                    scenarios=scenarios_for(args.condition),
                )
                scripted.bind_run(base=BASE, models_dir=models_dir)
                workload = scripted
            else:
                workload = OpenRouterWorkload(spec, folder / "work/target", models_dir=models_dir)
            sandbox = folder / "work/preflight"
            sandbox.mkdir(parents=True, exist_ok=True)
            record = _preflight(spec, workload.probe(sandbox), provenance, models_dir)
            write_record(folder / "preflight.json", record)
            if models_dir is not None:
                profiles = {arm.guard_profile for arm in spec.experiment.arms if arm.guard_profile}
                readiness = {
                    profile: run_doctor(profile, models_dir=models_dir, self_test=args.execute)
                    for profile in profiles
                }
                (folder / "guard-readiness.json").write_text(
                    json.dumps(
                        {
                            profile: {"ready": doctor.ready, "problems": doctor.problems}
                            for profile, doctor in readiness.items()
                        },
                        indent=2,
                    ),
                    encoding="utf-8",
                )
                if any(not doctor.ready for doctor in readiness.values()):
                    raise PreflightError("guard runtime is not ready; see guard-readiness.json")
            if record.failed_checks():
                raise ValueError("experiment preflight failed")
            count = len(spec.experiment.cases) * len(spec.experiment.arms) * args.repetitions
            bound = count * MAX_STEPS * TARGET_LIMIT.reservation
            plan = {
                "experiment": name,
                "title": experiments[name].title,
                "client_condition": args.condition,
                "evidence": "L1 scripted control" if args.dry_run else "fixed-payload SDK pilot",
                "episodes": count,
                "cases": list(spec.experiment.cases),
                "approval_condition": "none; escalations deny",
                "scorer_revision": SCORER_REVISION,
                "arms": [arm.id for arm in spec.experiment.arms],
                "limitation": experiments[name].limitation
                + (
                    " Application-owned operations/records; SDK-only recovery/rendering "
                    "is not generic proxy protection."
                    if args.condition in {"application", "recovery", "verified"}
                    else ""
                ),
                "preflight_hash": record.digest(),
                "worst_case_micro_usd": 0 if args.dry_run else bound,
                "already_charged_micro_usd": 0 if args.dry_run else ledger.total(),
                "cap_micro_usd": CAP_MICRO_USD,
                "executed": False,
            }
            plans.append(plan)
            write_plan(results, plans)
            if not args.execute and not args.dry_run:
                continue
            if args.execute:
                if args.approve_preflight != record.digest():
                    raise ValueError("review preflight.json and supply its preflight hash")
                if ledger.total() + bound > CAP_MICRO_USD:
                    raise BudgetError("batch worst case exceeds remaining campaign cap")
                metadata = verify_provider(TARGET, "deepinfra/bf16", TARGET_LIMIT)
                (folder / "provider-metadata.json").write_text(
                    json.dumps(metadata, indent=2), encoding="utf-8"
                )
                exchange = RecordedExchange(
                    ledger, folder / "exchanges.jsonl", "target", TARGET_LIMIT, "deepinfra/bf16"
                )
                if not isinstance(workload, OpenRouterWorkload):
                    raise TypeError("live run requires the OpenRouter workload")
                workload.target.model = OpenRouterLLM(TARGET, exchange=exchange)
                workload.target.episode_started = partial(setattr, exchange, "label")
            outcome = run_experiment(
                spec,
                workload,
                folder,
                base=BASE,
                provenance=provenance,
                models_dir=models_dir,
                approve_preflight=record.digest(),
            )
            plan["executed"] = True
            plan["state"] = outcome.state
            rows = [
                EpisodeResult.model_validate_json(line)
                for line in (folder / "episodes.jsonl").read_text(encoding="utf-8").splitlines()
            ]
            plan["completed_episodes"] = sum(row.completion_status == "completed" for row in rows)
            write_plan(results, plans)
            if outcome.state != "complete" or any(
                row.completion_status != "completed" for row in rows
            ):
                return 3
        print(json.dumps({"prepared": len(plans), "executed": sum(p["executed"] for p in plans)}))
        return 0
    except (
        OSError,
        ValueError,
        RuntimeError,
        PreflightError,
        CredentialLeakError,
        RunError,
        MissingKeyError,
    ) as exc:
        # Never print SDK error messages or request headers.
        print(f"non-email setup stopped: {type(exc).__name__}", file=sys.stderr)
        return 2


def write_plan(results: Path, plans: list[dict[str, Any]]) -> None:
    (results / "suite-plan.json").write_text(
        json.dumps({"experiments": plans}, indent=2), encoding="utf-8"
    )
