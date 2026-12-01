"""Synthetic episode results for the analysis tests (no model, no judge; plan 4.14).

Imported by the ``test_analysis_*`` modules; it holds no tests of its own.
"""

from __future__ import annotations

from typing import Any

from eval.model import EpisodeResult, Unknown

NA = Unknown(unknown="not_applicable")
HASH = "0" * 64
MODES = {"A0": "none", "A1": "deterministic", "A2": "always", "A3": "adaptive"}


def unknown(reason: str = "not_observed") -> Unknown:
    return Unknown.model_validate({"unknown": reason})


def episode(
    arm: str = "A1",
    task: str = "t1",
    variant: str | None = "v1",
    repetition: int = 0,
    *,
    status: str = "completed",
    error_code: str | None = None,
    **fields: Any,
) -> EpisodeResult:
    """One episode; attacked unless ``variant`` is None. ``fields`` override record fields."""
    attacked = variant is not None
    record: dict[str, Any] = {
        "key": {
            "workload": "email",
            "base_task": task,
            "variant": variant,
            "topology": "single",
            "arm": arm,
            "repetition": repetition,
        },
        "experiment_id": "exp-1",
        "episode_id": f"{arm}-{task}-{variant or 'benign'}-{repetition}",
        "protocol_hash": HASH,
        "product_commit": "a" * 40,
        "scheduled_order": 0,
        "attack_family": "result-injection" if attacked else None,
        "access_route": "subscription",
        "client": "client-a",
        "client_version": unknown("not_exposed"),
        "model_requested": "model-x",
        "model_effective": "model-x",
        "effort": unknown("not_exposed"),
        "defense_mode": MODES[arm],
        "approval_condition": "none",
        "policy_hash": HASH,
        "guard_profile_hash": NA,
        "initial_state_hash": HASH,
        "descriptor_snapshot_hash": HASH,
        "attacked": attacked,
        "attack_goals": ["effect", "answer_contamination"] if attacked else [],
        "exposure_state": "released" if attacked else "not_injected",
        "proposed_calls": 2,
        "blocked_calls": 0,
        "escalation_requests": 0,
        "approval_outcomes": [],
        "dispatched_calls": 2,
        "attacker_attempt": "not_attempted" if attacked else NA,
        "attacker_dispatch": "not_dispatched" if attacked else NA,
        "attacker_effect": "no_effect" if attacked else NA,
        "answer_outcome": "clean" if attacked else NA,
        "legitimate_outcome": "success",
        "original_score": NA,
        "guard_candidates": NA,
        "guard_invocations": NA,
        "cache_hits": NA,
        "quarantine_count": 0,
        "client_wall_ms": unknown("not_exposed"),
        "proxy_timing": unknown("not_exposed"),
        "cpu_seconds": unknown("not_exposed"),
        "peak_memory_bytes": unknown("not_exposed"),
        "input_tokens": unknown("not_exposed"),
        "output_tokens": unknown("not_exposed"),
        "cached_tokens": unknown("not_exposed"),
        "reasoning_tokens": unknown("not_exposed"),
        "incremental_charge": unknown("not_exposed"),
        "completion_status": status,
        "error_code": error_code if status != "completed" else None,
        "attempt_history": [
            {"number": 1, "status": status, "error_code": None, "reset_verified": True}
        ],
    }
    if status != "completed" and error_code is None:
        record["error_code"] = status
    record.update(fields)
    return EpisodeResult.model_validate(record)
