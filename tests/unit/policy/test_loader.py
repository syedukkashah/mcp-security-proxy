from pathlib import Path
from typing import Literal

import pytest
from pydantic import BaseModel, ValidationError

from mcp_security_proxy.policy.loader import PolicyError, load_policy, parse_policy
from mcp_security_proxy.policy.model import (
    Constraint,
    PolicyConfig,
    PolicyDefaults,
    Rule,
    ServerConfig,
)

RULE = '\n[[rules]]\nid="read"\nserver="fs"\ntool="read_*"\nimpact="read"\naction="allow"\n'


def test_valid_policy_file(tmp_path: Path) -> None:
    path = tmp_path / "policy.toml"
    path.write_text("version=1" + RULE, encoding="utf-8")
    config = load_policy(path)
    assert config.version == 1
    assert config.rules[0].id == "read"
    assert config.defaults == PolicyDefaults()
    assert config.defaults.unknown_tool == "block"
    assert config.defaults.unreviewed_description == "neutral"
    assert config.defaults.changed_tool == "block"
    assert config.defaults.hint_raises_to == "escalate"
    assert config.defaults.metadata_indicator == "withhold"
    assert config.defaults.name_collision == "withhold"
    assert config.defaults.secret_echo == "escalate"  # noqa: S105
    assert ServerConfig(id="fs").trust == "untrusted"


def test_example_loads() -> None:
    path = Path(__file__).resolve().parents[3] / "examples" / "policy.example.toml"
    config = load_policy(path)
    assert len(config.rules) == 3
    assert {rule.action for rule in config.rules} == {"allow", "escalate", "block"}


@pytest.mark.parametrize("value", [True, 1.0])
def test_policy_version_check_is_inherited_when_redeclared(value: object) -> None:
    class ExtendedPolicy(PolicyConfig):
        version: Literal[1]

    assert ExtendedPolicy.model_validate({"version": 1}).version == 1
    with pytest.raises(ValidationError, match="version must be an integer") as caught:
        ExtendedPolicy.model_validate({"version": value})
    assert caught.value.errors()[0]["loc"] == ("version",)


@pytest.mark.parametrize(
    "text",
    [
        "version=[",
        "version=1\nversion=1",
        "",
        "version=2",
        "version=true",
        'version="1"',
        "version=1.0",
        "version=1\nunknown=true",
        'version=1\n[defaults]\nunknown_tool="allow"',
        'version=1\n[defaults]\nchanged_tool="allow"',
        'version=1\n[defaults]\nhint_raises_to="allow"',
        'version=1\n[defaults]\nmetadata_indicator="allow"',
        'version=1\n[defaults]\nname_collision="allow"',
        'version=1\n[defaults]\nsecret_echo="allow"',
        'version=1\n[defaults]\nsecret_echo="warn"',
        'version=1\n[[servers]]\nid="fs"\ntrust="unknown"',
        "version=1" + RULE + RULE,
        "version=1" + RULE.replace('impact="read"', 'impact="unknown"'),
        "version=1" + RULE.replace('action="allow"', 'action="unknown"'),
        "version=1" + RULE + '[[rules.constraints]]\nargument="x"\nkind="unknown"',
        "version=1" + RULE + '[[rules.constraints]]\nargument="x"\nkind="allowed_values"',
        "version=1" + RULE + '[[rules.constraints]]\nargument="x"\nkind="max_length"',
        "version=1"
        + RULE
        + '[[rules.constraints]]\nargument="x"\nkind="denied_regex"\nvalues=["["]',
        "version=1"
        + RULE
        + '[[rules.constraints]]\nargument="x"\nkind="max_length"\nlimit=1\non_violation="allow"',
        "version=1"
        + RULE
        + '[[rules.constraints]]\nargument="x"\nkind="max_length"\nlimit=1\non_violation="warn"',
        "version=1" + RULE + "typo=true",
    ],
)
def test_load_errors(text: str) -> None:
    with pytest.raises(PolicyError):
        parse_policy(text)


def test_finding_defaults_accept_their_relaxed_values() -> None:
    config = parse_policy(
        'version=1\n[defaults]\nmetadata_indicator="warn"\nname_collision="warn"\n'
        'secret_echo="block"'
    )
    assert config.defaults.metadata_indicator == "warn"
    assert config.defaults.name_collision == "warn"
    assert config.defaults.secret_echo == "block"  # noqa: S105


@pytest.mark.parametrize(
    "kind", ["path_prefix", "allowed_values", "denied_regex", "domain_allowlist"]
)
def test_list_constraints_require_only_values(kind: str) -> None:
    for parameters in ("", "limit=1", 'values=["ok"]\nlimit=1', "values=[1]"):
        text = (
            "version=1"
            + RULE
            + f'[[rules.constraints]]\nargument="x"\nkind="{kind}"\n'
            + parameters
        )
        with pytest.raises(PolicyError):
            parse_policy(text)


@pytest.mark.parametrize(
    "parameters", ["limit=0", "limit=-1", "limit=true", "limit=1.5", 'limit=1\nvalues=["x"]']
)
def test_max_length_requires_positive_integer_only(parameters: str) -> None:
    with pytest.raises(PolicyError):
        parse_policy(
            "version=1"
            + RULE
            + '[[rules.constraints]]\nargument="x"\nkind="max_length"\n'
            + parameters
        )


def test_unreadable_and_non_utf8_files(tmp_path: Path) -> None:
    for path in (tmp_path / "missing", tmp_path):
        with pytest.raises(PolicyError, match="Cannot read policy"):
            load_policy(path)
    bad = tmp_path / "bad.toml"
    bad.write_bytes(b"\xff")
    with pytest.raises(PolicyError):
        load_policy(bad)


def test_load_errors_do_not_echo_values() -> None:
    sentinel = "SENSITIVE_POLICY_CONTENT"
    for text in (f'version="{sentinel}"', f'version=1\n[defaults]\nunknown_tool="{sentinel}"'):
        with pytest.raises(PolicyError) as caught:
            parse_policy(text)
        assert sentinel not in str(caught.value)


@pytest.mark.parametrize(
    "model",
    [
        PolicyConfig(version=1),
        PolicyDefaults(),
        ServerConfig(id="fs"),
        Rule(id="r", server="*", tool="*", impact="read", action="allow"),
        Constraint(argument="x", kind="max_length", limit=1),
    ],
)
def test_models_are_frozen_and_forbid_extra(model: BaseModel) -> None:
    with pytest.raises(ValidationError):
        model.model_validate({**model.model_dump(), "unknown": True})
    key = next(iter(type(model).model_fields))
    with pytest.raises(ValidationError, match="frozen"):
        setattr(model, key, getattr(model, key))


def test_constraint_on_violation_defaults_to_block_and_accepts_escalate() -> None:
    constraint = '[[rules.constraints]]\nargument="x"\nkind="max_length"\nlimit=1\n'
    config = parse_policy("version=1" + RULE + constraint)
    assert config.rules[0].constraints[0].on_violation == "block"
    config = parse_policy("version=1" + RULE + constraint + 'on_violation="escalate"')
    assert config.rules[0].constraints[0].on_violation == "escalate"


def test_sensitive_arguments_parse_with_defaults() -> None:
    sensitive = (
        '[[rules.sensitive]]\nargument="to"\nkind="recipient"\nvalues=["Lee@Corp.Example.Test"]\n'
    )
    config = parse_policy("version=1" + RULE + sensitive)
    assert config.defaults.unnamed_sensitive == "escalate"
    declared = config.rules[0].sensitive[0]
    assert (declared.argument, declared.kind.value, declared.values) == (
        "to",
        "recipient",
        ["Lee@Corp.Example.Test"],
    )


@pytest.mark.parametrize(
    "text",
    [
        '[[rules.sensitive]]\nargument="to"\nkind="email"\n',
        '[[rules.sensitive]]\nargument="to"\nkind="recipient"\nvalues=["not-an-address"]\n',
        '[[rules.sensitive]]\nargument="u"\nkind="url"\nvalues=["ftp://x/y"]\n',
        '[[rules.sensitive]]\nkind="path"\n',
    ],
)
def test_invalid_sensitive_declarations_are_rejected(text: str) -> None:
    with pytest.raises(PolicyError):
        parse_policy("version=1" + RULE + text)


def test_unnamed_sensitive_rejects_other_values() -> None:
    with pytest.raises(PolicyError):
        parse_policy('version=1\n[defaults]\nunnamed_sensitive="warn"')
