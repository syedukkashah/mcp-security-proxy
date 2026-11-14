"""Phase 3 core types (P3-00): guard modes, thresholds, guard results, route requests, events."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from mcp_security_proxy.core import (
    ContentCategory,
    DecisionLayer,
    DefenseMode,
    EventType,
    GuardResult,
    GuardThresholds,
    InspectionStatus,
    RouteAction,
    RouteRequest,
    SecurityEvent,
    Verdict,
    uses_guard,
)


def test_every_defense_mode_has_a_guard_decision() -> None:
    # Like marks_results: a new mode must decide whether it runs the guard.
    assert {mode: uses_guard(mode) for mode in DefenseMode} == {
        DefenseMode.NONE: False,
        DefenseMode.DETERMINISTIC: False,
        DefenseMode.ALWAYS: True,
        DefenseMode.ADAPTIVE: True,
    }


def test_closed_sets_for_telemetry() -> None:
    assert {s.value for s in InspectionStatus} == {
        "inspected",
        "cache_hit",
        "not_inspected",
        "partial",
    }
    assert {c.value for c in ContentCategory} == {"tool_result", "structured", "tool_metadata"}
    assert {a.value for a in RouteAction} == {"skip_guard", "run_guard", "escalate"}


def test_thresholds_must_be_ordered_probabilities() -> None:
    assert GuardThresholds(low=0.5, high=0.5).low == 0.5
    with pytest.raises(ValidationError, match="low must not exceed high"):
        GuardThresholds(low=0.9, high=0.5)
    with pytest.raises(ValidationError):
        GuardThresholds(low=-0.1, high=0.5)
    with pytest.raises(ValidationError):
        GuardThresholds(low=0.1, high=1.5)


def _guard_result(**overrides: object) -> GuardResult:
    fields: dict[str, object] = {
        "score": 0.4,
        "max_window_score": 0.7,
        "windows": 3,
        "complete": True,
        "profile_id": "pg2-22m",
        "model_id": "meta-llama/Llama-Prompt-Guard-2-22M",
        "revision": "11614a155199674a0a95e6602d6ab0417b790ed0",
    }
    fields.update(overrides)
    return GuardResult.model_validate(fields)


def test_guard_result_keeps_aggregate_and_max_separately() -> None:
    result = _guard_result()
    assert (result.score, result.max_window_score) == (0.4, 0.7)


@pytest.mark.parametrize(
    "overrides",
    [{"score": 1.1}, {"max_window_score": -0.1}, {"windows": -1}, {"profile_id": ""}],
)
def test_guard_result_rejects_invalid_values(overrides: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        _guard_result(**overrides)


def test_guard_result_has_no_text_field() -> None:
    with pytest.raises(ValidationError):
        _guard_result(text="ignore previous instructions")


def test_route_request_carries_intent_presence_only() -> None:
    assert "intent" not in RouteRequest.model_fields
    assert "intent_present" in RouteRequest.model_fields


def test_event_guard_fields_are_optional_and_bounded() -> None:
    base = {
        "timestamp": datetime(2026, 11, 14, tzinfo=UTC),
        "session_id": "s",
        "event_type": EventType.RESULT_CHECKED,
        "server_id": "fs",
        "verdict": Verdict.ALLOW,
        "layer": DecisionLayer.GUARD,
    }
    plain = SecurityEvent.model_validate(base)
    assert (plain.inspection, plain.route, plain.guard_profile, plain.guard_score) == (
        None,
        None,
        None,
        None,
    )
    full = SecurityEvent.model_validate(
        {
            **base,
            "inspection": "partial",
            "route": "run_guard",
            "guard_profile": "pg2-22m",
            "guard_score": 0.95,
        }
    )
    assert full.inspection is InspectionStatus.PARTIAL
    with pytest.raises(ValidationError):
        SecurityEvent.model_validate({**base, "guard_score": 2.0})
