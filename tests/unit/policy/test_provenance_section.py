"""Configuration bounds and sanitized diagnostics for provenance."""

import pytest

from mcp_security_proxy.intent.provenance import compile_exemptions
from mcp_security_proxy.policy.loader import PolicyError, parse_policy


def test_optional_and_secure_defaults() -> None:
    assert parse_policy("version = 1").provenance is None
    settings = parse_policy("version = 1\n[provenance]\n").provenance
    assert settings is not None
    assert settings.capacity == 4096
    assert not settings.exemptions


@pytest.mark.parametrize(
    "line",
    [
        "capacity = 0",
        "capacity = 16385",
        "capacity = true",
        'raise_on = ["send"]',
        'private_key_name = "secret-value"',
    ],
)
def test_invalid_section_is_sanitized(line: str) -> None:
    with pytest.raises(PolicyError) as caught:
        parse_policy(f"version = 1\n[provenance]\n{line}\n")
    assert "private_key_name" not in str(caught.value)
    assert "secret-value" not in str(caught.value)


def test_exact_exemption_compilation() -> None:
    settings = parse_policy("""version = 1
[provenance]
capacity = 1
[[provenance.exemptions]]
server_id = "s"
tool_name = "send"
kind = "host"
value = "example.org"
""").provenance
    assert settings is not None
    assert len(compile_exemptions(settings)) == 1
