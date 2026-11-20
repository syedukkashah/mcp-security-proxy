"""The optional ``[approval]`` policy section (Phase 4, ADR-0011 sections 1 and 1a)."""

from __future__ import annotations

import pytest

from mcp_security_proxy.core import (
    ApprovalMode,
    ApprovalModePolicy,
    ApprovalSettings,
    ImpactClass,
    resolve_approval_mode,
)
from mcp_security_proxy.policy.loader import PolicyError, parse_policy


def section(body: str) -> ApprovalModePolicy:
    config = parse_policy(f"version = 1\n[approval]\n{body}\n")
    assert config.approval is not None
    return config.approval.mode_policy()


def test_absent_section_means_no_approval() -> None:
    assert parse_policy("version = 1\n").approval is None


def test_empty_section_is_the_secure_preset_with_no_explicit_fields() -> None:
    policy = section("")
    assert policy.startup == ApprovalSettings()
    assert policy.explicit_fields == frozenset()


@pytest.mark.parametrize("mode", list(ApprovalMode))
def test_a_mode_alone_selects_its_preset(mode: ApprovalMode) -> None:
    policy = section(f'mode = "{mode.value}"')
    pure = resolve_approval_mode(ApprovalModePolicy(startup=ApprovalSettings()), mode)
    assert policy.startup == pure
    assert policy.explicit_fields == frozenset()


def test_explicit_fields_override_the_preset_and_are_recorded() -> None:
    policy = section('mode = "in-chat"\noversize = "deny"\ntimeout_s = 30\nmax_prompts = 5')
    assert policy.startup.mode is ApprovalMode.IN_CHAT
    assert policy.startup.terminal_only == frozenset()  # still the preset
    assert policy.startup.oversize == "deny"
    assert policy.startup.timeout_s == 30.0
    assert policy.startup.max_prompts == 5
    assert policy.explicit_fields == {"oversize", "timeout_s", "max_prompts"}


def test_a_value_equal_to_the_preset_is_still_explicit() -> None:
    policy = section('terminal_only = ["send", "high_impact"]\nin_chat = true')
    assert policy.explicit_fields == {"terminal_only", "in_chat"}
    # Frozen: another mode keeps these values (ADR-0011 section 1a).
    in_chat = resolve_approval_mode(policy, ApprovalMode.IN_CHAT)
    assert in_chat.terminal_only == {ImpactClass.SEND, ImpactClass.HIGH_IMPACT}


def test_runtime_controls_parse_and_are_not_override_fields() -> None:
    policy = section('runtime_downgrade = "confirm"\nmode_lease_s = 600')
    assert policy.startup.runtime_downgrade == "confirm"
    assert policy.startup.mode_lease_s == 600
    assert policy.explicit_fields == frozenset()


def test_truncate_gives_the_migration_error() -> None:
    with pytest.raises(PolicyError) as caught:
        section('oversize = "truncate"')
    text = str(caught.value)
    assert "approval.oversize" in text
    assert 'oversize = "truncate" was removed' in text
    assert '"terminal" or "deny"' in text


@pytest.mark.parametrize(
    "body",
    ["in_chat = false\nterminal = false", 'mode = "terminal-only"\nterminal = false'],
)
def test_an_effective_configuration_without_a_channel_is_rejected(body: str) -> None:
    with pytest.raises(PolicyError, match="need in_chat or terminal"):
        section(body)


def test_terminal_only_mode_may_disable_the_form_with_terminal_on() -> None:
    policy = section('mode = "secure"\nin_chat = false')
    assert policy.startup.in_chat is False


@pytest.mark.parametrize(
    ("line", "location"),
    [
        ('timeout_s = "120"', "approval.timeout_s"),
        ("timeout_s = true", "approval.timeout_s"),
        ("timeout_s = 0", "approval.timeout_s"),
        ("timeout_s = 3601", "approval.timeout_s"),
        ("timeout_s = inf", "approval.timeout_s"),
        ("timeout_s = nan", "approval.timeout_s"),
        ('max_prompts = "20"', "approval.max_prompts"),
        ("max_prompts = true", "approval.max_prompts"),
        ("max_prompts = 2.0", "approval.max_prompts"),
        ("max_prompts = 0", "approval.max_prompts"),
        ("max_prompts = 1001", "approval.max_prompts"),
        ('mode_lease_s = "300"', "approval.mode_lease_s"),
        ("mode_lease_s = 29", "approval.mode_lease_s"),
        ("mode_lease_s = 901", "approval.mode_lease_s"),
        ('in_chat = "true"', "approval.in_chat"),
        ("in_chat = 1", "approval.in_chat"),
        ('terminal = "false"', "approval.terminal"),
        ('terminal_only = "send"', "approval.terminal_only"),
        ('terminal_only = ["everything"]', "approval.terminal_only"),
        ('oversize = "show"', "approval.oversize"),
        ('mode = "off"', "approval.mode"),
        ('mode = "none"', "approval.mode"),
        ('runtime_downgrade = "allow"', "approval.runtime_downgrade"),
        ("approve_all = true", "approval.approve_all"),
    ],
)
def test_invalid_values_are_rejected(line: str, location: str) -> None:
    with pytest.raises(PolicyError, match=location.replace(".", r"\.")):
        section(line)


def test_errors_never_echo_values() -> None:
    with pytest.raises(PolicyError) as caught:
        section('mode = "keep-me-secret"')
    assert "keep-me-secret" not in str(caught.value)


def test_section_must_be_a_table() -> None:
    with pytest.raises(PolicyError, match="approval"):
        parse_policy("version = 1\napproval = true\n")
