"""Phase 3 core types (P3-00): guard modes, thresholds, guard results, route requests, events."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from mcp_security_proxy.core import (
    ContentCategory,
    Coverage,
    DecisionLayer,
    DefenseMode,
    EventType,
    GuardResult,
    GuardSettings,
    GuardThresholds,
    ImpactClass,
    InspectionStatus,
    RouteAction,
    RouteRequest,
    SecurityEvent,
    SourceExemption,
    ToolExemption,
    ToolInspectionRecord,
    ToolInspectionState,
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
    assert {s.value for s in InspectionStatus} == {"inspected", "cache_hit", "not_inspected"}
    assert {c.value for c in Coverage} == {"complete", "truncated"}
    assert {s.value for s in ToolInspectionState} == {
        "passed",
        "flagged",
        "awaiting_inspection",
        "inspection_failed",
        "incomplete",
        "exempted",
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


def test_route_request_has_no_trusted_server_input() -> None:
    # Owner, 2026-11-15: trusting the server does not make its content safe.
    assert "server_trusted" not in RouteRequest.model_fields
    assert "exempted" in RouteRequest.model_fields


# --------------------------------------------------------------------------- settings


def test_guard_settings_defaults_follow_the_owner_answers() -> None:
    settings = GuardSettings()
    assert settings.profile is None  # the registry's ungated default
    assert settings.taint_impacts == {ImpactClass.WRITE, ImpactClass.SEND, ImpactClass.HIGH_IMPACT}
    assert (settings.oversize, settings.non_text) == ("truncate", "withhold")
    assert settings.request_deadline_s is None
    assert settings.source_exemptions == ()
    assert settings.tool_exemptions == ()


def test_taint_can_be_narrowed_to_send_and_high_impact_only() -> None:
    narrow = GuardSettings(taint_impacts=frozenset({ImpactClass.SEND, ImpactClass.HIGH_IMPACT}))
    assert ImpactClass.WRITE not in narrow.taint_impacts
    for scope in ({ImpactClass.SEND}, {ImpactClass.READ, ImpactClass.SEND}, set()):
        with pytest.raises(ValidationError, match="taint_impacts"):
            GuardSettings(taint_impacts=frozenset(scope))


@pytest.mark.parametrize(
    "field", ["listing_deadline_s", "readiness_timeout_s", "inspection_timeout_s"]
)
def test_deadlines_must_be_positive(field: str) -> None:
    with pytest.raises(ValidationError):
        GuardSettings.model_validate({field: 0})


def test_settings_reject_unknown_policies() -> None:
    with pytest.raises(ValidationError):
        GuardSettings.model_validate({"oversize": "medium_risk"})
    with pytest.raises(ValidationError):
        GuardSettings.model_validate({"non_text": "allow"})


def test_exemptions_are_exact() -> None:
    assert SourceExemption(server_id="fs").tool_name is None
    ToolExemption(server_id="fs", tool_name="read", fingerprint="a" * 64)
    with pytest.raises(ValidationError):
        ToolExemption(server_id="fs", tool_name="read", fingerprint="not-a-digest")


def test_inspection_records_hold_only_completed_outcomes() -> None:
    fields: dict[str, object] = {
        "server_id": "fs",
        "tool_name": "read",
        "fingerprint": "b" * 64,
        "config_id": "cfg",
        "state": "flagged",
        "score": 0.7,
        "profile_id": "horizon-small",
        "recorded_at": datetime(2026, 11, 15, tzinfo=UTC),
    }
    assert ToolInspectionRecord.model_validate(fields).state is ToolInspectionState.FLAGGED
    for state in ("awaiting_inspection", "inspection_failed", "incomplete", "exempted"):
        with pytest.raises(ValidationError):
            ToolInspectionRecord.model_validate({**fields, "state": state})
    with pytest.raises(ValidationError, match="timezone"):
        ToolInspectionRecord.model_validate({**fields, "recorded_at": datetime(2026, 11, 15)})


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
            "inspection": "inspected",
            "route": "run_guard",
            "guard_profile": "pg2-22m",
            "guard_score": 0.95,
            "guard_latency_ms": 12.5,
            "readiness_wait_ms": 0.0,
            "coverage": "truncated",
            "delivered_content": {"length": 3, "sha256": "0" * 64},
            "session_tainted": True,
            "tool_inspection": "flagged",
        }
    )
    assert full.coverage is Coverage.TRUNCATED
    assert full.tool_inspection is ToolInspectionState.FLAGGED
    with pytest.raises(ValidationError):
        SecurityEvent.model_validate({**base, "guard_score": 2.0})
