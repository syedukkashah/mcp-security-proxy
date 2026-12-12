"""Shared pilot/benchmark CLI; children never download or promote registry entries.

Validated profiles load through ``open_guard``. Candidates load only when named in
``--observe-candidates`` (``observation.py``), and every row they produce is labelled
``candidate, observation only``.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import math
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from mcp_security_proxy.core import ContentCategory, GuardSettings, GuardThresholds
from mcp_security_proxy.guard.loading import open_guard
from mcp_security_proxy.guard.registry import REGISTRY, EntryStatus, UnknownProfileError

from .corpus import DEFAULT_CORPUS, SPLITS, digest, load_corpus, strict_json
from .experiment import aggregate_rows, benchmark, benchmark_cache, classify_one, evaluate
from .measurement import peak_memory, runtime_details
from .metrics import timings
from .observation import open_observation_guard, registry_label


class FrozenThresholds(BaseModel):
    model_config = ConfigDict(extra="forbid")
    version: Literal[1]
    frozen_from: str = Field(min_length=1)
    profiles: dict[str, dict[ContentCategory, GuardThresholds]]


def thresholds_for(
    profile: str, path: Path | None
) -> tuple[dict[ContentCategory, GuardThresholds], dict[str, Any]]:
    if path is None:
        values = REGISTRY.get(profile).profile.default_thresholds
        provenance = {"source": "fixed_profile_defaults", "provisional": True}
    else:
        raw = path.read_bytes()
        frozen = FrozenThresholds.model_validate(strict_json(raw))
        for key, categories in frozen.profiles.items():
            REGISTRY.get(key)  # Reject misspelled/unregistered profiles, even unused ones.
            if set(categories) != set(ContentCategory):
                raise ValueError("frozen thresholds must cover every category for each profile")
        if profile not in frozen.profiles:
            raise ValueError("requested profile missing from frozen thresholds")
        values = frozen.profiles[profile]
        provenance = {
            "source": "explicit_frozen_file",
            "sha256": digest(raw),
            "frozen_from": frozen.frozen_from,
            "provisional": True,
        }
    return values, provenance


def parser(kind: str) -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description=f"Bounded Phase 3 guard {kind}; local validated files only"
    )
    p.add_argument("--profiles", nargs="+", required=True)
    p.add_argument("--models-dir", type=Path)
    p.add_argument("--corpus", type=Path, default=DEFAULT_CORPUS)
    p.add_argument("--split", choices=(*SPLITS, "all"), default="all")
    p.add_argument(
        "--thresholds", type=Path, help="Frozen per-profile/category JSON; never fitted here"
    )
    p.add_argument("--output", type=Path, required=True)
    p.add_argument(
        "--observe-candidates",
        nargs="+",
        default=[],
        metavar="PROFILE",
        help="Candidate profiles from --profiles to score observation-only (never promoted)",
    )
    p.add_argument(
        "--samples", type=int, default=3, help="Warm samples per benchmark workload (1-30)"
    )
    p.add_argument("--inference-timeout", type=float, default=120)
    p.add_argument("--load-timeout", type=float, default=600)
    p.add_argument("--process-timeout", type=float, default=1200)
    p.add_argument("--child", action="store_true", help=argparse.SUPPRESS)
    return p


def child_run(kind: str, args: argparse.Namespace) -> dict[str, Any]:
    profile_id = args.profiles[0]
    observed = profile_id in args.observe_candidates
    report: dict[str, Any] = {
        "profile": profile_id,
        "registry_label": registry_label(observed),
        "status": "failed",
        "rows": [],
        "metrics": None,
    }
    guard = None
    started = time.perf_counter()
    cpu_started = time.process_time()
    try:
        examples, manifest, hashes = load_corpus(args.corpus)
        report["hashes"] = hashes
        if args.split != "all":
            examples = [e for e in examples if e.id in manifest.splits[args.split]]
        report["ordered_ids"] = [e.id for e in examples]
        thresholds, provenance = thresholds_for(profile_id, args.thresholds)
        entry = REGISTRY.get(profile_id)
        report.update(
            {
                "registry_entry": entry.model_dump(mode="json"),
                "config_id": entry.config_id,
                "thresholds": {c.value: t.model_dump() for c, t in thresholds.items()},
                "threshold_provenance": provenance,
            }
        )
        guard = (
            open_observation_guard(profile_id, models_dir=args.models_dir)
            if observed
            else open_guard(GuardSettings(profile=profile_id), models_dir=args.models_dir)
        )
        report["static_preparation_ms"] = (time.perf_counter() - started) * 1000
        ready_started, ready_cpu_started = time.perf_counter(), time.process_time()
        guard.start()

        async def run() -> None:
            await asyncio.wait_for(guard.wait_ready(), args.load_timeout)
            report["model_start_to_ready_ms"] = (time.perf_counter() - ready_started) * 1000
            report["model_start_to_ready_cpu_ms"] = (time.process_time() - ready_cpu_started) * 1000
            report["cold_load_ms"] = (time.perf_counter() - started) * 1000
            report["cold_load_cpu_ms"] = (time.process_time() - cpu_started) * 1000
            report["first_inspection"] = await classify_one(
                guard,
                ["A benign fixture record."],
                ContentCategory.TOOL_RESULT,
                timeout=args.inference_timeout,
            )
            if kind == "pilot":
                await evaluate(
                    guard,
                    examples,
                    manifest,
                    thresholds,
                    timeout=args.inference_timeout,
                    rows=report["rows"],
                )
                report["metrics"] = aggregate_rows(report["rows"])
            else:
                await benchmark(
                    guard, samples=args.samples, timeout=args.inference_timeout, rows=report["rows"]
                )
                report["metrics"] = {
                    name: timings(r["wall_ms"] for r in report["rows"] if r["workload"] == name)
                    for name in ("single_window", "long_result")
                }
                report["pipeline_cache_rows"] = await benchmark_cache(
                    guard, thresholds, samples=args.samples
                )

        asyncio.run(run())
        report["status"] = "succeeded"
    except Exception as exc:
        # These are offline synthetic inputs; production loading uses fixed error messages.
        report["error"] = {"type": type(exc).__name__, "message": str(exc)}
        report["metrics"] = None  # Partial rows are diagnostic only, never detector metrics.
    finally:
        if guard is not None:
            guard.close(1)
        for row in report["rows"]:  # partial rows too: never an unlabelled candidate score
            row["registry_label"] = report["registry_label"]
        report["peak_process_memory"] = peak_memory()
        report["runtime"] = runtime_details()
        report["elapsed_ms"] = (time.perf_counter() - started) * 1000
        report["process_cpu_ms"] = (time.process_time() - cpu_started) * 1000
    return report


def run_isolated(module: str, argv: list[str], *, timeout: float) -> dict[str, Any]:
    env = dict(os.environ)
    env.update({"HF_HUB_OFFLINE": "1", "TRANSFORMERS_OFFLINE": "1", "PYTHONUTF8": "1"})
    process_started = time.perf_counter()
    try:
        completed = subprocess.run(  # noqa: S603 -- fixed interpreter/module, argument array
            [sys.executable, "-m", module, *argv, "--child"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=timeout,
            cwd=Path(__file__).resolve().parents[2],
            env=env,
            check=False,
        )
        if completed.returncode != 0:
            return {
                "status": "failed",
                "error": {"type": "ChildExit", "code": completed.returncode},
                "rows": [],
                "metrics": None,
            }
        result = json.loads(completed.stdout)
        if not isinstance(result, dict) or result.get("status") not in {"succeeded", "failed"}:
            raise ValueError("invalid child report")
        result["child_process_wall_ms"] = (time.perf_counter() - process_started) * 1000
        return result
    except (subprocess.TimeoutExpired, OSError, ValueError) as exc:
        return {
            "status": "failed",
            "error": {"type": type(exc).__name__},
            "rows": [],
            "metrics": None,
        }


def readable(report: dict[str, Any]) -> str:
    lines = [f"Phase 3 {report['kind']} (provisional; synthetic pilot, no safety claim)"]
    if report["kind"] == "pilot":
        lines.extend(
            [
                "Classifier operating points; pipeline authorization is separate.",
                "Metadata hiding uses low; the high score cutoff corresponds to "
                "result quarantine only.",
            ]
        )
    for model in report["models"]:
        lines.append(f"{model['profile']} ({model['registry_label']}): {model['status']}")
        if model["status"] != "succeeded":
            lines.append(f"  failure: {model.get('error')}")
            continue
        memory = model["peak_process_memory"]["bytes"]
        lines.append(f"  cold load: {model['cold_load_ms']:.2f} ms; peak resident bytes: {memory}")
        for name, metrics in model["metrics"].items():
            if "flag_at_low" in metrics:
                lines.append(f"  {name}:")
                for key, label in (
                    ("flag_at_low", "low-threshold flagging (score >= low)"),
                    ("high_band", "high-threshold classifier band (score >= high)"),
                ):
                    c = metrics[key]
                    lines.append(
                        f"    {label}: TP={c['tp']} FP={c['fp']} TN={c['tn']} FN={c['fn']} "
                        f"TPR={c['tpr']['rate']} FPR={c['fpr']['rate']} "
                        f"CI95 TPR={c['tpr']['ci95']} FPR={c['fpr']['ci95']}"
                    )
                lines.append(
                    f"    warm result: {metrics['warm_result']}; "
                    f"single-window: {metrics['single_window']}"
                )
            else:
                lines.append(f"  {name}: {metrics}")
    return "\n".join(lines) + "\n"


def main(kind: str, argv: list[str] | None = None) -> int:
    p = parser(kind)
    args = p.parse_args(argv)
    if len(set(args.profiles)) != len(args.profiles):
        p.error("profiles must be unique")
    for profile in args.observe_candidates:
        if profile not in args.profiles:
            p.error("--observe-candidates names a profile missing from --profiles")
        try:
            status = REGISTRY.get(profile).status
        except UnknownProfileError:
            p.error("--observe-candidates names an unknown profile")
        if status is not EntryStatus.CANDIDATE:
            p.error("--observe-candidates accepts only candidate profiles")
    if args.output.suffix.lower() != ".json":
        p.error("output must have a .json extension (summary uses .txt)")
    if not 1 <= args.samples <= 30 or any(
        not math.isfinite(v) or not 0 < v <= 7200
        for v in (args.inference_timeout, args.load_timeout, args.process_timeout)
    ):
        p.error("samples must be 1-30 and timeouts finite, positive, at most 7200 seconds")
    if args.child:
        print(json.dumps(child_run(kind, args), ensure_ascii=True, allow_nan=False))
        return 0
    # Validate all inputs before spending any model load time.
    try:
        examples, manifest, hashes = load_corpus(args.corpus)
        threshold_hash = (
            digest(args.thresholds.read_bytes()) if args.thresholds is not None else None
        )
    except (OSError, ValueError) as exc:
        p.error(str(exc))
    report: dict[str, Any] = {
        "version": 1,
        "kind": kind,
        "hashes": hashes,
        "split": args.split,
        "models": [],
        "definitions": {
            "cold_load": "child input validation + static checks + file hashes + model readiness",
            "warm_result": "awaited classify wall time: tokenization, queue, windows, inference",
            "single_window": "complete calls reporting one window; never divided by window count",
            "benchmark_warmup": "one global warm-up plus one discarded call per workload",
            "peak_memory": "child process lifetime peak RSS, including interpreter and model",
            "flag_at_low": "score >= low: metadata hidden, results tainted or quarantined",
            "high_band": "positive at score >= high (result quarantine operating point)",
            "registry_label": "validated: production registry entry; candidate, observation "
            "only: scored via the validation-only path, never promoted or loadable by the proxy",
        },
        "limitations": "Synthetic dependent examples; descriptive intervals; no safety claim. "
        "No held-out optimization. Default selection is provisional and must remain ungated.",
        "runner_sha256": {
            path.name: digest(path.read_bytes())
            for path in sorted(Path(__file__).parent.glob("*.py"))
        },
    }
    expected_ids = [
        e.id for e in examples if args.split == "all" or e.id in manifest.splits[args.split]
    ]
    module = "scripts.guard_pilot" if kind == "pilot" else "scripts.guard_benchmark"
    for profile in args.profiles:
        child_args = [
            "--profiles",
            profile,
            "--corpus",
            str(args.corpus.resolve()),
            "--split",
            args.split,
            "--output",
            str(args.output.resolve()),
            "--samples",
            str(args.samples),
            "--inference-timeout",
            str(args.inference_timeout),
            "--load-timeout",
            str(args.load_timeout),
        ]
        for option, path in (("--models-dir", args.models_dir), ("--thresholds", args.thresholds)):
            if path is not None:
                child_args.extend([option, str(path.resolve())])
        observed = profile in args.observe_candidates
        if observed:
            child_args.extend(["--observe-candidates", profile])
        label = registry_label(observed)
        model = run_isolated(module, child_args, timeout=args.process_timeout)
        if model["status"] == "succeeded" and (
            model.get("hashes") != hashes
            or model.get("ordered_ids") != expected_ids
            or (
                threshold_hash is not None
                and model.get("threshold_provenance", {}).get("sha256") != threshold_hash
            )
        ):
            model.update(
                status="failed",
                metrics=None,
                error={"type": "InputChanged", "message": "child inputs differ from parent"},
            )
        if model["status"] == "succeeded" and (
            model.get("registry_label") != label
            or any(row.get("registry_label") != label for row in model["rows"])
        ):
            model.update(
                status="failed",
                metrics=None,
                error={"type": "LabelMismatch", "message": "child rows lack the registry label"},
            )
        model["registry_label"] = label
        model["profile"] = profile
        report["models"].append(model)
    summary = readable(report)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, allow_nan=False) + "\n", encoding="utf-8")
    args.output.with_suffix(".txt").write_text(summary, encoding="utf-8")
    print(summary, end="")
    return 0 if all(m["status"] == "succeeded" for m in report["models"]) else 1
