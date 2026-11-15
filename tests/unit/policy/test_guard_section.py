"""The optional ``[guard]`` policy section (Phase 3, ADR-0009; plan section 3.4)."""

from __future__ import annotations

import pytest

from mcp_security_proxy.core import (
    ContentCategory,
    GuardSettings,
    GuardThresholds,
    ImpactClass,
    SourceExemption,
    ToolExemption,
)
from mcp_security_proxy.policy.loader import PolicyError, parse_policy

FINGERPRINT = "a" * 64

FULL = f"""
version = 1

[guard]
profile = "wolf-small"
taint_impacts = ["send", "high_impact"]
oversize = "withhold"
non_text = "forward"
listing_deadline_s = 5
readiness_timeout_s = 12.5
inspection_timeout_s = 4
request_deadline_s = 55
delivery_margin_s = 0.5
max_pending = 2
cache_entries = 16

[guard.thresholds.tool_result]
low = 0.4
high = 0.8

[guard.thresholds.tool_metadata]
low = 0.3
high = 0.7

[[guard.source_exemptions]]
server_id = "docs"

[[guard.source_exemptions]]
server_id = "fs"
tool_name = "read_file"

[[guard.tool_exemptions]]
server_id = "fs"
tool_name = "write_file"
fingerprint = "{FINGERPRINT}"
"""


def test_policy_without_guard_section_has_none() -> None:
    assert parse_policy("version=1").guard is None


def test_empty_guard_section_gives_the_defaults() -> None:
    assert parse_policy("version=1\n[guard]\n").guard == GuardSettings()


def test_full_guard_section_is_parsed_into_guard_settings() -> None:
    guard = parse_policy(FULL).guard
    assert guard == GuardSettings(
        profile="wolf-small",
        thresholds={
            ContentCategory.TOOL_RESULT: GuardThresholds(low=0.4, high=0.8),
            ContentCategory.TOOL_METADATA: GuardThresholds(low=0.3, high=0.7),
        },
        taint_impacts=frozenset({ImpactClass.SEND, ImpactClass.HIGH_IMPACT}),
        oversize="withhold",
        non_text="forward",
        listing_deadline_s=5.0,
        readiness_timeout_s=12.5,
        inspection_timeout_s=4.0,
        request_deadline_s=55.0,
        delivery_margin_s=0.5,
        max_pending=2,
        cache_entries=16,
        source_exemptions=(
            SourceExemption(server_id="docs"),
            SourceExemption(server_id="fs", tool_name="read_file"),
        ),
        tool_exemptions=(
            ToolExemption(server_id="fs", tool_name="write_file", fingerprint=FINGERPRINT),
        ),
    )


@pytest.mark.parametrize(
    ("section", "location"),
    [
        ("typo = 1", "guard.typo"),
        ('oversize = "drop"', "guard.oversize"),
        ('non_text = "keep"', "guard.non_text"),
        ('taint_impacts = ["high_impact"]', "guard.taint_impacts"),
        ('taint_impacts = ["read", "write", "send", "high_impact"]', "guard.taint_impacts"),
        ("listing_deadline_s = 0", "guard.listing_deadline_s"),
        ("request_deadline_s = -1", "guard.request_deadline_s"),
        ("max_pending = 0", "guard.max_pending"),
        ("cache_entries = -1", "guard.cache_entries"),
        ("[guard.thresholds.unknown]\nlow = 0.1\nhigh = 0.2", "guard.thresholds.unknown"),
        ("[guard.thresholds.structured]\nlow = 0.9\nhigh = 0.2", "guard.thresholds.structured"),
        ("[guard.thresholds.structured]\nlow = 0.1\nhigh = 1.5", "guard.thresholds.structured"),
        ("[guard.thresholds.structured]\nlow = 0.1\nhigh = 0.5\nmid = 0.3", "guard.thresholds"),
        ('[[guard.source_exemptions]]\ntool_name = "x"', "guard.source_exemptions"),
        (
            '[[guard.tool_exemptions]]\nserver_id = "fs"\ntool_name = "x"\nfingerprint = "abc"',
            "guard.tool_exemptions",
        ),
    ],
)
def test_invalid_guard_section_is_rejected_by_location(section: str, location: str) -> None:
    with pytest.raises(PolicyError) as caught:
        parse_policy(f"version=1\n[guard]\n{section}\n")
    assert location in str(caught.value)


def test_guard_section_errors_do_not_echo_values() -> None:
    sentinel = "SENSITIVE_GUARD_VALUE"
    with pytest.raises(PolicyError) as caught:
        parse_policy(f'version=1\n[guard]\nprofile = 3\noversize = "{sentinel}"\n')
    assert sentinel not in str(caught.value)
