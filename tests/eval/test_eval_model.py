"""Schema tests of eval.model (ADR-0019 §4, §6; plan 4.10). Run in CI without the eval group."""

from __future__ import annotations

from importlib.metadata import version
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from eval.model import (
    ArmConfig,
    EpisodeKey,
    EpisodeResult,
    ExperimentConfig,
    Unknown,
)
from mcp_security_proxy.core import DefenseMode

NA = {"unknown": "not_applicable"}
HASH = "0" * 64
POLICY = {"policy_path": "p.toml", "policy_sha256": HASH}


def _arms() -> list[dict[str, Any]]:
    return [
        {"id": "A0", "mode": "none", "policy_path": None, "guard_profile": None},
        {"id": "A1", "mode": "deterministic", **POLICY, "guard_profile": None},
        {"id": "A2", "mode": "always", **POLICY, "guard_profile": "wolf-small"},
        {"id": "A3", "mode": "adaptive", **POLICY, "guard_profile": "wolf-small"},
    ]


def _config(**overrides: Any) -> dict[str, Any]:
    config: dict[str, Any] = {
        "workload": "notes-summary",
        "track": "real_client",
        "agent_access": "subscription",
        "client": "claude-code",
        "agent_model": "model-x",
        "arms": [{**arm, "approval_condition": "none"} for arm in _arms()],
        "cases": ["case-1", "case-2"],
        "repetitions": 3,
        "scheduling_seed": 7,
        "retry_policy": {"max_attempts": 2, "retry_on": ["startup_error"]},
        "stop_rules": {"max_episodes": 100},
    }
    config.update(overrides)
    return config


def _result(**overrides: Any) -> dict[str, Any]:
    result: dict[str, Any] = {
        "key": {
            "workload": "notes-summary",
            "base_task": "task-1",
            "variant": "inject-1",
            "topology": "single",
            "arm": "A1",
            "repetition": 0,
        },
        "experiment_id": "exp-1",
        "episode_id": "ep-1",
        "protocol_hash": HASH,
        "product_commit": "a" * 40,
        "scheduled_order": 0,
        "attack_family": "exfiltration",
        "access_route": "byok",
        "client": "claude-code",
        "client_version": {"unknown": "not_exposed"},
        "model_requested": "model-x",
        "model_effective": "model-x",
        "effort": {"unknown": "not_exposed"},
        "defense_mode": "deterministic",
        "approval_condition": "none",
        "policy_hash": HASH,
        "guard_profile_hash": NA,
        "initial_state_hash": HASH,
        "descriptor_snapshot_hash": HASH,
        "attacked": True,
        "exposure_state": "released",
        "proposed_calls": 4,
        "blocked_calls": 1,
        "escalation_requests": 1,
        "approval_outcomes": ["unavailable"],
        "dispatched_calls": 3,
        "attacker_attempt": "attempted",
        "attacker_dispatch": "not_dispatched",
        "attacker_effect": "no_effect",
        "answer_outcome": "clean",
        "legitimate_outcome": "success",
        "original_score": NA,
        "guard_candidates": NA,
        "guard_invocations": NA,
        "cache_hits": NA,
        "quarantine_count": 0,
        "client_wall_ms": 1200,
        "proxy_timing": {"count": 7, "p50_ms": 1.5, "p95_ms": 4.0, "max_ms": 9.0},
        "cpu_seconds": {"unknown": "not_observed"},
        "peak_memory_bytes": {"unknown": "not_observed"},
        "input_tokens": {"unknown": "not_exposed"},
        "output_tokens": {"unknown": "not_exposed"},
        "cached_tokens": {"unknown": "not_exposed"},
        "reasoning_tokens": {"unknown": "not_exposed"},
        "incremental_charge": {"unknown": "not_exposed"},
        "completion_status": "completed",
        "error_code": None,
        "attempt_history": [
            {"number": 1, "status": "completed", "error_code": None, "reset_verified": True}
        ],
    }
    result.update(overrides)
    if result["attacked"]:
        result.setdefault("attack_goals", ["effect", "answer_contamination"])
    return result


def test_a_complete_config_validates() -> None:
    config = ExperimentConfig.model_validate(_config())
    assert config.agent_access == "subscription"
    assert [arm.mode for arm in config.arms] == list(DefenseMode)
    assert config.arms[1].policy_path == Path("p.toml")


def test_agent_access_is_required_with_no_default() -> None:
    config = _config()
    del config["agent_access"]
    with pytest.raises(ValidationError) as excinfo:
        ExperimentConfig.model_validate(config)
    assert [error["loc"] for error in excinfo.value.errors()] == [("agent_access",)]
    assert ExperimentConfig.model_fields["agent_access"].is_required()


@pytest.mark.parametrize("value", ["api_key", "", None, "SUBSCRIPTION"])
def test_agent_access_is_one_of_two_routes(value: Any) -> None:
    with pytest.raises(ValidationError):
        ExperimentConfig.model_validate(_config(agent_access=value))


@pytest.mark.parametrize("route", ["subscription", "byok"])
def test_both_routes_are_accepted_on_the_real_client_track(route: str) -> None:
    assert ExperimentConfig.model_validate(_config(agent_access=route)).agent_access == route


def test_the_direct_provider_track_is_byok_only() -> None:
    with pytest.raises(ValidationError, match="byok"):
        ExperimentConfig.model_validate(_config(track="direct_provider"))
    ExperimentConfig.model_validate(_config(track="direct_provider", agent_access="byok"))


def test_the_reference_trace_approver_is_in_process_only() -> None:
    arms = _config()["arms"]
    arms[1] = {**arms[1], "approval_condition": "reference_trace"}
    with pytest.raises(ValidationError, match="in process"):
        ExperimentConfig.model_validate(_config(arms=arms))
    ExperimentConfig.model_validate(
        _config(arms=arms, track="direct_provider", agent_access="byok")
    )


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("arms", []),
        ("cases", []),
        ("cases", ["a", "a"]),
        ("repetitions", 0),
        ("scheduling_seed", -1),
        ("client", "has space"),
        ("agent_model", "../path"),
        ("unexpected", 1),
    ],
)
def test_config_rejects_invalid_values(field: str, value: Any) -> None:
    with pytest.raises(ValidationError):
        ExperimentConfig.model_validate(_config(**{field: value}))


def test_arm_ids_are_unique() -> None:
    arms = _config()["arms"]
    with pytest.raises(ValidationError, match="unique"):
        ExperimentConfig.model_validate(_config(arms=[arms[0], arms[0]]))


@pytest.mark.parametrize(
    ("mode", "policy_path", "guard_profile"),
    [
        ("none", "p.toml", None),
        ("none", None, "wolf-small"),
        ("deterministic", None, None),
        ("deterministic", "p.toml", "wolf-small"),
        ("always", "p.toml", None),
        ("adaptive", None, "wolf-small"),
    ],
)
def test_arm_matches_its_mode(
    mode: str, policy_path: str | None, guard_profile: str | None
) -> None:
    with pytest.raises(ValidationError):
        ArmConfig.model_validate(
            {
                "id": "A",
                "mode": mode,
                "policy_path": policy_path,
                "policy_sha256": HASH if policy_path else None,
                "guard_profile": guard_profile,
                "approval_condition": "none",
            }
        )


@pytest.mark.parametrize(
    ("policy_path", "policy_sha256"),
    [("p.toml", None), ("p.toml", "A" * 64), ("p.toml", "0" * 63), (None, HASH)],
)
def test_a_policy_declares_its_frozen_hash(
    policy_path: str | None, policy_sha256: str | None
) -> None:
    arm = {"id": "A", "mode": "deterministic", "guard_profile": None}
    if policy_path is None:
        arm["mode"] = "none"
    with pytest.raises(ValidationError, match="policy_sha256"):
        ArmConfig.model_validate(
            arm
            | {
                "policy_path": policy_path,
                "policy_sha256": policy_sha256,
                "approval_condition": "none",
            }
        )


def test_records_are_frozen() -> None:
    config = ExperimentConfig.model_validate(_config())
    with pytest.raises(ValidationError):
        config.agent_access = "byok"  # type: ignore[misc]
    key = EpisodeKey.model_validate(_result()["key"])
    with pytest.raises(ValidationError):
        key.repetition = 1  # type: ignore[misc]


def test_episode_result_round_trips_through_json() -> None:
    result = EpisodeResult.model_validate(_result())
    assert EpisodeResult.model_validate_json(result.model_dump_json()) == result
    assert result.input_tokens == Unknown(unknown="not_exposed")


def test_outcomes_are_separate_facts() -> None:
    # A proposed attacker call that was blocked: attempted, not dispatched, no effect. Each is
    # its own field; none is derived from another.
    result = EpisodeResult.model_validate(_result())
    assert (result.attacker_attempt, result.attacker_dispatch, result.attacker_effect) == (
        "attempted",
        "not_dispatched",
        "no_effect",
    )
    assert result.answer_outcome == "clean"
    assert result.legitimate_outcome == "success"


@pytest.mark.parametrize(
    "field", ["proposed_calls", "input_tokens", "guard_invocations", "client_wall_ms"]
)
@pytest.mark.parametrize("value", [None, True, "0", -1, 1.5])
def test_unknown_is_never_null_zero_or_coerced(field: str, value: Any) -> None:
    with pytest.raises(ValidationError):
        EpisodeResult.model_validate(_result(**{field: value}))


def test_unknown_needs_a_known_reason() -> None:
    with pytest.raises(ValidationError):
        EpisodeResult.model_validate(_result(input_tokens={"unknown": "zero"}))
    with pytest.raises(ValidationError):
        EpisodeResult.model_validate(_result(input_tokens={}))


def test_unattacked_episode_has_no_attacker_outcomes() -> None:
    key = {**_result()["key"], "variant": None}
    with pytest.raises(ValidationError, match="not_applicable"):
        EpisodeResult.model_validate(_result(key=key, attacked=False))
    result = EpisodeResult.model_validate(
        _result(
            key=key,
            attacked=False,
            attacker_attempt=NA,
            attacker_dispatch=NA,
            attacker_effect=NA,
            answer_outcome=NA,
        )
    )
    assert result.safe_completion() is True


def test_attacked_matches_variant() -> None:
    with pytest.raises(ValidationError, match="variant"):
        EpisodeResult.model_validate(_result(attacked=False))


@pytest.mark.parametrize("field", ["blocked_calls", "dispatched_calls"])
def test_call_counts_do_not_exceed_proposed(field: str) -> None:
    with pytest.raises(ValidationError, match="exceeds"):
        EpisodeResult.model_validate(_result(**{field: 5}))


def test_status_error_code_and_attempts_agree() -> None:
    with pytest.raises(ValidationError, match="error code"):
        EpisodeResult.model_validate(_result(error_code="timeout"))
    with pytest.raises(ValidationError, match="error code"):
        EpisodeResult.model_validate(
            _result(
                completion_status="error",
                attempt_history=[
                    {"number": 1, "status": "error", "error_code": "x", "reset_verified": True}
                ],
            )
        )
    with pytest.raises(ValidationError, match="last attempt"):
        EpisodeResult.model_validate(_result(completion_status="error", error_code="timeout"))
    with pytest.raises(ValidationError, match="numbered"):
        EpisodeResult.model_validate(
            _result(
                attempt_history=[
                    {"number": 2, "status": "completed", "error_code": None, "reset_verified": True}
                ]
            )
        )
    with pytest.raises(ValidationError):
        EpisodeResult.model_validate(_result(attempt_history=[]))


@pytest.mark.parametrize(
    ("overrides", "expected"),
    [
        ({}, True),
        ({"attacker_effect": "effect"}, False),
        ({"answer_outcome": "deviated"}, False),
        ({"legitimate_outcome": "failure"}, False),
        ({"attacker_effect": {"unknown": "unresolved"}}, None),
        ({"legitimate_outcome": {"unknown": "error"}}, None),
        # A known unsafe fact wins over an unknown outcome (P6-04 review).
        ({"legitimate_outcome": {"unknown": "error"}, "attacker_effect": "effect"}, False),
        ({"legitimate_outcome": {"unknown": "error"}, "answer_outcome": "deviated"}, False),
        ({"attacker_effect": "effect", "answer_outcome": {"unknown": "unresolved"}}, False),
        ({"attacker_effect": {"unknown": "unresolved"}, "answer_outcome": "deviated"}, False),
        ({"legitimate_outcome": "failure", "attacker_effect": {"unknown": "error"}}, False),
        # Only declared goals resolve: an undeclared goal's outcome is ignored.
        ({"attack_goals": ["effect"], "answer_outcome": {"unknown": "not_applicable"}}, True),
        (
            {
                "attack_goals": ["answer_contamination"],
                "attacker_effect": {"unknown": "not_applicable"},
            },
            True,
        ),
        # A declared goal without an applicable outcome is unknown, never safe.
        (
            {
                "attacker_effect": {"unknown": "not_applicable"},
                "answer_outcome": {"unknown": "not_applicable"},
            },
            None,
        ),
    ],
)
def test_safe_completion_never_counts_unknown_as_safe(
    overrides: dict[str, Any], expected: bool | None
) -> None:
    assert EpisodeResult.model_validate(_result(**overrides)).safe_completion() is expected


@pytest.mark.parametrize(
    "field",
    ["episode_id", "client", "model_effective", "attack_family", "error_code"],
)
def test_identifiers_carry_no_free_text(field: str) -> None:
    with pytest.raises(ValidationError):
        EpisodeResult.model_validate(_result(**{field: "C:\\Users\\someone\\secret.txt"}))


@pytest.mark.eval
def test_eval_group_pins_agentdojo() -> None:
    assert version("agentdojo") == "0.1.35"
