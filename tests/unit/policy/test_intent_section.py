"""The optional ``[intent]`` policy section (Phase 4, ADR-0013 §2)."""

from __future__ import annotations

import pytest

from mcp_security_proxy.core import ImpactClass, IntentSettings
from mcp_security_proxy.policy.loader import PolicyError, parse_policy


def test_absent_section_is_none() -> None:
    assert parse_policy("version = 1\n").intent is None


def test_empty_section_takes_the_defaults() -> None:
    config = parse_policy("version = 1\n[intent]\n")
    assert config.intent == IntentSettings()
    assert config.intent is not None
    assert config.intent.ttl_s == 43200.0


@pytest.mark.parametrize("value", ["3600", "1.5", "604800"])
def test_ttl_within_bounds(value: str) -> None:
    config = parse_policy(f"version = 1\n[intent]\nttl_s = {value}\n")
    assert config.intent is not None
    assert config.intent.ttl_s == float(value)


@pytest.mark.parametrize("value", ["0", "-1", "604801", "inf", "nan", '"forever"'])
def test_ttl_out_of_bounds_or_not_a_number_is_rejected(value: str) -> None:
    with pytest.raises(PolicyError, match=r"intent\.ttl_s"):
        parse_policy(f"version = 1\n[intent]\nttl_s = {value}\n")


def test_unknown_key_is_rejected_without_echoing_values() -> None:
    with pytest.raises(PolicyError) as caught:
        parse_policy('version = 1\n[intent]\nprompt_text = "keep-me-secret"\n')
    assert "intent.prompt_text" in str(caught.value)
    assert "keep-me-secret" not in str(caught.value)


def test_section_must_be_a_table() -> None:
    with pytest.raises(PolicyError, match="intent"):
        parse_policy("version = 1\nintent = 5\n")


def test_new_fields_default_to_the_secure_choices() -> None:
    config = parse_policy("version = 1\n[intent]\n")
    assert config.intent is not None
    assert config.intent.scope == "latest_prompt"
    assert config.intent.host_match == "exact"
    assert config.intent.raise_on == {ImpactClass.SEND, ImpactClass.HIGH_IMPACT}


def test_all_fields_parse() -> None:
    config = parse_policy(
        'version = 1\n[intent]\nttl_s = 600\nscope = "session"\n'
        'host_match = "subdomains"\nraise_on = ["read", "write", "send", "high_impact"]\n'
    )
    assert config.intent == IntentSettings(
        ttl_s=600,
        scope="session",
        host_match="subdomains",
        raise_on=frozenset(ImpactClass),
    )


@pytest.mark.parametrize(
    ("line", "location"),
    [
        ('scope = "forever"', "intent.scope"),
        ('scope = "all_sessions"', "intent.scope"),
        ('host_match = "suffix"', "intent.host_match"),
        ('host_match = "registrable_domain"', "intent.host_match"),
        ('raise_on = ["send"]', "intent.raise_on"),
        ('raise_on = ["high_impact", "write"]', "intent.raise_on"),
        ("raise_on = []", "intent.raise_on"),
        ('raise_on = ["send", "high_impact", "everything"]', "intent.raise_on"),
        ('raise_on = "send"', "intent.raise_on"),
    ],
)
def test_invalid_new_fields_are_rejected(line: str, location: str) -> None:
    with pytest.raises(PolicyError, match=location.replace(".", r"\.")):
        parse_policy(f"version = 1\n[intent]\n{line}\n")
