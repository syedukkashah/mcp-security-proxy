import os
from pathlib import Path

import pytest
from hypothesis import given
from hypothesis import strategies as st

from mcp_security_proxy.core import (
    DecisionContext,
    DecisionLayer,
    ImpactClass,
    Policy,
    ToolCall,
    ToolDescriptor,
    ToolHints,
    TrustStatus,
    Verdict,
)
from mcp_security_proxy.policy.engine import PolicyEngine
from mcp_security_proxy.policy.model import (
    Constraint,
    PolicyConfig,
    PolicyDefaults,
    Rule,
    SensitiveArgument,
)

CTX = DecisionContext(session_id="test")
TOOL = ToolDescriptor(server_id="fs", name="read_file", description="SENSITIVE_DESCRIPTION")
CALL = ToolCall(server_id="fs", tool_name="read_file", arguments={"path": "SENSITIVE_ARGUMENT"})


def rule(id: str = "read", **kwargs: object) -> Rule:
    return Rule.model_validate(
        {"id": id, "server": "fs", "tool": "read_*", "impact": "read", "action": "allow", **kwargs}
    )


def engine(*rules: Rule, defaults: PolicyDefaults | None = None) -> PolicyEngine:
    return PolicyEngine(
        PolicyConfig(version=1, rules=list(rules), defaults=defaults or PolicyDefaults()),
        root=Path("/work"),
        windows_paths=False,
    )


@pytest.mark.parametrize("action", list(Verdict))
def test_single_rule_and_reason(action: Verdict) -> None:
    policy: Policy = engine(rule(action=action))
    for decision in (
        policy.evaluate_tool(TOOL, TrustStatus.NEW, CTX),
        policy.evaluate_call(CALL, TOOL, TrustStatus.PINNED, CTX),
    ):
        assert decision.verdict == action
        assert decision.impact == ImpactClass.READ
        assert decision.layer == DecisionLayer.POLICY
        assert decision.latency_ms >= 0
        assert [(r.code, r.rule_id) for r in decision.reasons] == [
            (f"policy.rule_{action}", "read")
        ]


RULES = (
    rule("allow"),
    rule("escalate", action="escalate", impact="send"),
    rule("block", action="block", impact="write"),
    rule("unmatched", server="other", impact="high_impact"),
)


@given(st.permutations(RULES))
def test_rule_order_independent(rules: list[Rule]) -> None:
    decision = engine(*rules).evaluate_call(CALL, TOOL, TrustStatus.PINNED, CTX)
    baseline = engine(*RULES).evaluate_call(CALL, TOOL, TrustStatus.PINNED, CTX)
    assert decision.model_dump(exclude={"latency_ms"}) == baseline.model_dump(
        exclude={"latency_ms"}
    )
    assert decision.verdict == Verdict.BLOCK
    assert decision.impact == ImpactClass.SEND
    assert len(decision.reasons) == 3


@pytest.mark.parametrize(
    ("server", "tool"), [("FS", "read_file"), ("fs", "Read_file"), ("other", "read_file")]
)
def test_globs_are_case_sensitive(server: str, tool: str) -> None:
    descriptor = ToolDescriptor(server_id=server, name=tool)
    decision = engine(rule()).evaluate_tool(descriptor, TrustStatus.NEW, CTX)
    assert decision.verdict == Verdict.BLOCK  # the unknown_tool default (E3-F2)
    assert decision.impact is None
    assert decision.reasons[0].code == "policy.unknown_tool"


@pytest.mark.parametrize("default", ["escalate", "block"])
def test_unknown_tools_and_unlisted_calls(default: str) -> None:
    defaults = PolicyDefaults.model_validate({"unknown_tool": default})
    known_policy = engine(rule(), defaults=defaults)
    empty_policy = engine(defaults=defaults)
    for decision in (
        empty_policy.evaluate_tool(TOOL, TrustStatus.NEW, CTX),
        empty_policy.evaluate_call(CALL, TOOL, TrustStatus.NEW, CTX),
        known_policy.evaluate_call(CALL, None, None, CTX),
        known_policy.evaluate_call(
            CALL, ToolDescriptor(server_id="other", name=TOOL.name), None, CTX
        ),
    ):
        assert decision.verdict.value == default
        assert decision.impact is None
        assert decision.reasons[0].code == "policy.unknown_tool"


@pytest.mark.parametrize(
    ("declared", "hints", "expected", "raised"),
    [
        ("read", ToolHints(destructive=True), "high_impact", True),
        ("read", ToolHints(read_only=False), "write", True),
        ("read", ToolHints(destructive=True, read_only=False), "high_impact", True),
        ("read", ToolHints(read_only=True, destructive=False), "read", False),
        ("send", ToolHints(read_only=False), "send", False),
        ("write", ToolHints(read_only=True), "write", False),
        ("high_impact", ToolHints(read_only=True, destructive=False), "high_impact", False),
        ("high_impact", ToolHints(destructive=True), "high_impact", False),
        ("read", ToolHints(idempotent=False, open_world=True), "read", False),
        ("read", None, "read", False),
    ],
)
@pytest.mark.parametrize("action", ["allow", "block"])
def test_hints_only_raise(
    declared: str, hints: ToolHints | None, expected: str, raised: bool, action: str
) -> None:
    descriptor = TOOL.model_copy(update={"hints": hints})
    policy = engine(rule(impact=declared, action=action))
    for decision in (
        policy.evaluate_tool(descriptor, TrustStatus.NEW, CTX),
        policy.evaluate_call(CALL, descriptor, TrustStatus.PINNED, CTX),
    ):
        assert decision.impact == expected
        assert ("policy.hint_raised_impact" in {r.code for r in decision.reasons}) is raised
        assert decision.verdict == (
            "block" if action == "block" else "escalate" if raised else "allow"
        )


def test_hint_floor_compares_to_maximum_declared_impact() -> None:
    descriptor = TOOL.model_copy(update={"hints": ToolHints(read_only=False)})
    policy = engine(rule(), rule("write", impact="write"))
    assert policy.evaluate_tool(descriptor, TrustStatus.PINNED, CTX).verdict == Verdict.ALLOW
    block_floor = engine(rule(), defaults=PolicyDefaults(hint_raises_to="block"))
    assert block_floor.evaluate_tool(descriptor, TrustStatus.NEW, CTX).verdict == Verdict.BLOCK


@pytest.mark.parametrize("action", list(Verdict))
@pytest.mark.parametrize("changed_floor", ["escalate", "block"])
def test_changed_trust_never_relaxes(action: Verdict, changed_floor: str) -> None:
    policy = engine(
        rule(action=action), defaults=PolicyDefaults.model_validate({"changed_tool": changed_floor})
    )
    expected = "block" if action == Verdict.BLOCK or changed_floor == "block" else "escalate"
    for decision in (
        policy.evaluate_tool(TOOL, TrustStatus.CHANGED, CTX),
        policy.evaluate_call(CALL, TOOL, TrustStatus.CHANGED, CTX),
    ):
        assert decision.verdict == expected
        assert decision.impact == ImpactClass.READ
        assert decision.reasons[-1].code == "pinning.changed"


def test_changed_unknown_is_also_restricted() -> None:
    decision = engine().evaluate_tool(TOOL, TrustStatus.CHANGED, CTX)
    assert decision.verdict == Verdict.BLOCK
    assert {r.code for r in decision.reasons} == {"policy.unknown_tool", "pinning.changed"}


def test_constraints_of_every_matching_rule_and_tool_skips_arguments() -> None:
    policy = engine(
        rule(constraints=[Constraint(argument="path", kind="allowed_values", values=["safe"])]),
        rule(
            "also-constrained",
            constraints=[Constraint(argument="missing", kind="max_length", limit=10)],
        ),
    )
    assert policy.evaluate_tool(TOOL, TrustStatus.NEW, CTX).verdict == Verdict.ALLOW
    call = CALL.model_copy(update={"arguments": {"path": "safe"}})
    decision = policy.evaluate_call(call, TOOL, TrustStatus.PINNED, CTX)
    assert decision.verdict == Verdict.BLOCK
    assert [
        (r.code, r.rule_id) for r in decision.reasons if r.code == "policy.constraint_violation"
    ] == [("policy.constraint_violation", "also-constrained")]
    passing = call.model_copy(update={"arguments": {"path": "safe", "missing": "ok"}})
    assert policy.evaluate_call(passing, TOOL, TrustStatus.NEW, CTX).verdict == Verdict.ALLOW


@pytest.mark.parametrize("arguments", [{}, {"path": None}, {"path": 1}, {"path": []}])
def test_missing_or_nonstring_constrained_argument_blocks(arguments: dict[str, object]) -> None:
    call = ToolCall.model_validate(
        {"server_id": "fs", "tool_name": "read_file", "arguments": arguments}
    )
    policy = engine(rule(constraints=[Constraint(argument="path", kind="max_length", limit=10)]))
    assert policy.evaluate_call(call, TOOL, TrustStatus.NEW, CTX).verdict == Verdict.BLOCK


def _state_rule(on_violation: str, *, id: str = "read", action: str = "allow") -> Rule:
    return rule(
        id,
        action=action,
        constraints=[
            Constraint(
                argument="state",
                kind="allowed_values",
                values=["open"],
                on_violation=on_violation,  # type: ignore[arg-type]
            )
        ],
    )


def _state_call(**arguments: object) -> ToolCall:
    return ToolCall.model_validate(
        {"server_id": "fs", "tool_name": "read_file", "arguments": arguments}
    )


def test_escalating_constraint_escalates_a_wellformed_violation() -> None:
    policy = engine(_state_rule("escalate"))
    decision = policy.evaluate_call(_state_call(state="closed"), TOOL, TrustStatus.PINNED, CTX)
    assert decision.verdict == Verdict.ESCALATE
    assert [(r.code, r.rule_id) for r in decision.reasons][-1] == (
        "policy.constraint_violation",
        "read",
    )
    passing = policy.evaluate_call(_state_call(state="open"), TOOL, TrustStatus.PINNED, CTX)
    assert passing.verdict == Verdict.ALLOW


def test_constraint_without_on_violation_still_blocks() -> None:
    decision = engine(_state_rule("block")).evaluate_call(
        _state_call(state="closed"), TOOL, TrustStatus.PINNED, CTX
    )
    assert decision.verdict == Verdict.BLOCK


@pytest.mark.parametrize("arguments", [{}, {"state": None}, {"state": 1}, {"state": ["closed"]}])
def test_escalating_constraint_blocks_missing_or_nonstring_argument(
    arguments: dict[str, object],
) -> None:
    decision = engine(_state_rule("escalate")).evaluate_call(
        _state_call(**arguments), TOOL, TrustStatus.PINNED, CTX
    )
    assert decision.verdict == Verdict.BLOCK


def test_escalating_constraint_never_lowers_a_block() -> None:
    call = _state_call(state="closed", path="x" * 20)
    blocking = Constraint(argument="path", kind="max_length", limit=10)
    escalating = _state_rule("escalate").constraints[0]
    # Same rule: a violated block constraint wins.
    same_rule = engine(rule(constraints=[escalating, blocking]))
    assert same_rule.evaluate_call(call, TOOL, TrustStatus.PINNED, CTX).verdict == Verdict.BLOCK
    # Another matching rule blocks.
    other_rule = engine(_state_rule("escalate"), rule("deny", action="block"))
    assert other_rule.evaluate_call(call, TOOL, TrustStatus.PINNED, CTX).verdict == Verdict.BLOCK
    # A changed descriptor blocks by default.
    changed = engine(_state_rule("escalate")).evaluate_call(call, TOOL, TrustStatus.CHANGED, CTX)
    assert changed.verdict == Verdict.BLOCK


def test_reason_messages_are_fixed_templates_for_every_code() -> None:
    rules = [
        rule(
            action=action,
            id=f"SENSITIVE_RULE_{action}",
            constraints=[Constraint(argument="path", kind="allowed_values", values=["safe"])],
        )
        for action in Verdict
    ]
    descriptor = TOOL.model_copy(update={"hints": ToolHints(destructive=True)})
    decisions = [
        engine(*rules).evaluate_call(CALL, descriptor, TrustStatus.CHANGED, CTX),
        engine().evaluate_call(CALL, None, None, CTX),
    ]
    codes = {reason.code for decision in decisions for reason in decision.reasons}
    assert codes == {
        "policy.rule_allow",
        "policy.rule_escalate",
        "policy.rule_block",
        "policy.unknown_tool",
        "policy.hint_raised_impact",
        "policy.constraint_violation",
        "pinning.changed",
    }
    for decision in decisions:
        for reason in decision.reasons:
            assert "SENSITIVE" not in reason.message
            assert TOOL.name not in reason.message
            assert TOOL.server_id not in reason.message


def test_from_file_and_server_trust(tmp_path: Path) -> None:
    path = tmp_path / "policy.toml"
    path.write_text(
        'version=1\n[[servers]]\nid="fs"\ntrust="trusted"\n[[servers]]\nid="mail"', encoding="utf-8"
    )
    policy = PolicyEngine.from_file(path, root=tmp_path, windows_paths=False)
    assert policy.server_trust("fs") == "trusted"
    assert policy.server_trust("mail") == "untrusted"
    assert policy.server_trust("undeclared") == "untrusted"
    assert policy.server_trust("FS") == "untrusted"


@pytest.mark.parametrize("windows_paths", [False, True, None])
def test_path_mode_is_explicit_or_platform_default(windows_paths: bool | None) -> None:
    windows = os.name == "nt" if windows_paths is None else windows_paths
    root = Path("C:/work" if windows else "/work")
    policy = PolicyEngine(
        PolicyConfig(
            version=1,
            rules=[
                rule(
                    constraints=[
                        Constraint(argument="path", kind="path_prefix", values=["workspace"])
                    ]
                )
            ],
        ),
        root=root,
        windows_paths=windows_paths,
    )
    call = CALL.model_copy(update={"arguments": {"path": "WORKSPACE/file"}})
    assert policy.evaluate_call(call, TOOL, TrustStatus.NEW, CTX).verdict == (
        Verdict.ALLOW if windows else Verdict.BLOCK
    )


def test_engine_snapshots_mutable_lists_in_frozen_config() -> None:
    config = PolicyConfig(version=1, rules=[rule()])
    policy = PolicyEngine(config, root=Path("/work"))
    config.rules.clear()
    assert policy.evaluate_tool(TOOL, TrustStatus.NEW, CTX).verdict == Verdict.ALLOW


@pytest.mark.parametrize(
    "destination",
    [
        "mailto:safe@example.org?bcc=evil%40attacker.com",
        "user@[127.0.0.1] safe@example.org",
        r"https://attacker.com\@example.org",
    ],
)
def test_review_destination_bypasses_block_with_constraint_reason(destination: str) -> None:
    policy = engine(
        rule(
            constraints=[
                Constraint(argument="path", kind="domain_allowlist", values=["example.org"])
            ]
        )
    )
    call = CALL.model_copy(update={"arguments": {"path": destination}})
    decision = policy.evaluate_call(call, TOOL, TrustStatus.PINNED, CTX)
    assert decision.verdict == Verdict.BLOCK
    assert decision.reasons[-1].code == "policy.constraint_violation"
    assert decision.reasons[-1].rule_id == "read"
    assert all(destination not in reason.message for reason in decision.reasons)


# --- ADR-0023 section 3: sensitive arguments ---------------------------------------------------


def sensitive_rule(
    id: str = "send",
    *,
    argument: str = "to",
    kind: str = "recipient",
    values: list[str] | None = None,
) -> Rule:
    return rule(id, sensitive=[{"argument": argument, "kind": kind, "values": values or []}])


def call_with(**arguments: object) -> ToolCall:
    return ToolCall.model_validate(
        {"server_id": "fs", "tool_name": "read_file", "arguments": arguments}
    )


def test_sensitive_values_policy_without_declarations_is_empty() -> None:
    assert engine(rule()).sensitive_values(call_with(to="a@b.example")) == ()


def test_sensitive_values_unpinned_value_is_returned() -> None:
    (value,) = engine(sensitive_rule()).sensitive_values(call_with(to="Lee@X.example"))
    assert (value.argument, value.kind.value, value.forms) == (
        "to",
        "recipient",
        ("lee@x.example",),
    )


def test_sensitive_values_pinned_value_is_excluded_after_normalisation() -> None:
    policy = engine(sensitive_rule(values=["lee@x.example"]))
    assert policy.sensitive_values(call_with(to="  Lee@X.EXAMPLE ")) == ()
    assert policy.sensitive_values(call_with(to="mailto:lee@x.example")) == ()
    assert len(policy.sensitive_values(call_with(to="eve@evil.example"))) == 1


def test_sensitive_values_pinned_path_suffix_matches() -> None:
    policy = engine(sensitive_rule(argument="path", kind="path", values=["c.md"]))
    assert policy.sensitive_values(call_with(path="/Work/A/B/C.md")) == ()
    assert len(policy.sensitive_values(call_with(path="/work/a/b/d.md"))) == 1


def test_sensitive_values_url_pin_is_exact_on_path_and_query() -> None:
    policy = engine(
        sensitive_rule(argument="url", kind="url", values=["https://api.example/v1/items"])
    )
    assert policy.sensitive_values(call_with(url="HTTPS://API.example/v1/./items/")) == ()
    assert len(policy.sensitive_values(call_with(url="https://api.example/v1/items?q=secret"))) == 1


def test_sensitive_values_every_matching_rule_contributes() -> None:
    other = rule(
        "other",
        sensitive=[{"argument": "document_id", "kind": "identifier"}],
    )
    pinned = sensitive_rule("pinned", values=["a@b.example"])
    values = engine(sensitive_rule("send"), other, pinned).sensitive_values(
        call_with(to="a@b.example", document_id="Doc-1")
    )
    assert sorted((v.argument, v.forms) for v in values) == [
        ("document_id", ("doc-1",)),
        ("to", ("a@b.example",)),
    ]


def test_sensitive_values_ignores_non_matching_rules() -> None:
    elsewhere = Rule.model_validate(
        {
            "id": "other",
            "server": "mail",
            "tool": "*",
            "impact": "send",
            "action": "allow",
            "sensitive": [{"argument": "to", "kind": "recipient"}],
        }
    )
    assert engine(elsewhere).sensitive_values(call_with(to="a@b.example")) == ()


@pytest.mark.parametrize(
    "arguments",
    [{}, {"to": 7}, {"to": None}, {"to": ["a@b.example"]}, {"to": "not an address"}, {"to": ""}],
)
def test_sensitive_values_skips_unjudgeable_and_evaluate_blocks(
    arguments: dict[str, object],
) -> None:
    policy = engine(sensitive_rule())
    call = call_with(**arguments)
    assert policy.sensitive_values(call) == ()
    decision = policy.evaluate_call(call, TOOL, TrustStatus.PINNED, CTX)
    assert decision.verdict == Verdict.BLOCK
    reason = decision.reasons[-1]
    assert (reason.code, reason.rule_id, reason.argument) == (
        "policy.sensitive_unjudgeable",
        "send",
        "to",
    )
    assert "not an address" not in reason.message


def test_unjudgeable_pinned_argument_still_blocks() -> None:
    policy = engine(sensitive_rule(values=["a@b.example"]))
    decision = policy.evaluate_call(call_with(to=5), TOOL, TrustStatus.PINNED, CTX)
    assert decision.verdict == Verdict.BLOCK


def test_unjudgeable_overlong_value_blocks() -> None:
    policy = engine(sensitive_rule(argument="path", kind="path"))
    decision = policy.evaluate_call(call_with(path="a/" * 2000), TOOL, TrustStatus.PINNED, CTX)
    assert decision.verdict == Verdict.BLOCK


def test_judgeable_sensitive_value_does_not_change_the_verdict() -> None:
    policy = engine(sensitive_rule(values=["a@b.example"]))
    decision = policy.evaluate_call(call_with(to="a@b.example"), TOOL, TrustStatus.PINNED, CTX)
    assert decision.verdict == Verdict.ALLOW
    assert [r.code for r in decision.reasons] == ["policy.rule_allow"]
    unpinned = policy.evaluate_call(call_with(to="x@y.example"), TOOL, TrustStatus.PINNED, CTX)
    assert unpinned.verdict == Verdict.ALLOW  # the pipeline, not the engine, asks for approval


@pytest.mark.parametrize("action", [Verdict.ESCALATE, Verdict.BLOCK])
def test_unjudgeable_never_lowers_a_verdict(action: Verdict) -> None:
    declared = [{"argument": "to", "kind": "recipient", "values": ["a@b.example"]}]
    policy = engine(rule("send", action=action.value, sensitive=declared))
    decision = policy.evaluate_call(call_with(), TOOL, TrustStatus.PINNED, CTX)
    assert decision.verdict == Verdict.BLOCK
    held = policy.evaluate_call(call_with(to="a@b.example"), TOOL, TrustStatus.PINNED, CTX)
    assert held.verdict == action
    other = engine(
        rule("block", action="block"), sensitive_rule("send", values=["a@b.example"])
    ).evaluate_call(call_with(to="a@b.example"), TOOL, TrustStatus.PINNED, CTX)
    assert other.verdict == Verdict.BLOCK


def test_unjudgeable_reports_each_argument_of_each_rule() -> None:
    policy = engine(sensitive_rule("a", argument="to"), sensitive_rule("b", argument="cc"))
    decision = policy.evaluate_call(call_with(to="x@y.example"), TOOL, TrustStatus.PINNED, CTX)
    assert [(r.rule_id, r.argument) for r in decision.reasons if r.argument] == [("b", "cc")]
    assert decision.verdict == Verdict.BLOCK


def test_sensitive_checks_skipped_without_descriptor_or_call() -> None:
    policy = engine(sensitive_rule())
    assert policy.evaluate_tool(TOOL, TrustStatus.PINNED, CTX).verdict == Verdict.ALLOW
    unlisted = policy.evaluate_call(call_with(), None, TrustStatus.PINNED, CTX)
    assert [r.code for r in unlisted.reasons] == ["policy.unknown_tool"]


def test_a_pinned_path_does_not_cover_another_file_with_the_same_name() -> None:
    declaration = SensitiveArgument(argument="path", kind="path", values=["/work/notes/todo.md"])
    policy = engine(rule(sensitive=[declaration]))
    pinned = ToolCall(
        server_id="fs", tool_name="read_file", arguments={"path": "/work/notes/todo.md"}
    )
    other = ToolCall(server_id="fs", tool_name="read_file", arguments={"path": "/etc/todo.md"})
    assert policy.sensitive_values(pinned) == ()
    assert [value.argument for value in policy.sensitive_values(other)] == ["path"]


def flow_engine(
    *rules: Rule, trust: str = "trusted", descriptions: str | None = None, **defaults: object
) -> PolicyEngine:
    server: dict[str, object] = {"id": "fs", "trust": trust}
    if descriptions is not None:
        server["descriptions"] = descriptions
    return PolicyEngine(
        PolicyConfig.model_validate(
            {
                "version": 1,
                "servers": [server],
                "rules": [r.model_dump() for r in rules],
                "defaults": defaults,
            }
        ),
        root=Path("/work"),
        windows_paths=False,
    )


@pytest.mark.parametrize(
    ("trust", "outputs", "unmarked", "expected"),
    [
        ("untrusted", ["trusted"], "trusted", "untrusted"),  # the server decides first
        ("trusted", [], "untrusted", "untrusted"),  # no matching rule: unmarked
        ("trusted", [], "trusted", "trusted"),
        ("trusted", [None], "untrusted", "untrusted"),
        ("trusted", [None], "trusted", "trusted"),
        ("trusted", ["trusted"], "untrusted", "trusted"),
        ("trusted", ["untrusted"], "trusted", "untrusted"),
        ("trusted", ["trusted", "untrusted"], "trusted", "untrusted"),  # any untrusted rule
        ("trusted", ["trusted", None], "untrusted", "untrusted"),
    ],
)
def test_result_trust(trust: str, outputs: list[str | None], unmarked: str, expected: str) -> None:
    rules = [rule(f"r{i}", output=output) for i, output in enumerate(outputs)]
    policy = flow_engine(*rules, trust=trust, unmarked_output=unmarked)
    assert policy.result_trust(CALL) == expected


def test_result_trust_of_an_unlisted_server_is_untrusted() -> None:
    other = ToolCall(server_id="web", tool_name="read_page", arguments={})
    assert flow_engine(rule(output="trusted")).result_trust(other) == "untrusted"


@pytest.mark.parametrize(
    ("trust", "setting", "expected"),
    [
        ("untrusted", None, "schema"),
        ("trusted", None, "server"),
        ("untrusted", "server", "server"),
        ("trusted", "schema", "schema"),
    ],
)
def test_descriptions(trust: str, setting: str | None, expected: str) -> None:
    assert flow_engine(rule(), trust=trust, descriptions=setting).descriptions("fs") == expected
    assert flow_engine(rule(), trust="trusted").descriptions("unlisted") == "schema"


def test_sensitive_arguments_of_every_matching_rule() -> None:
    policy = engine(sensitive_rule("a", argument="to"), sensitive_rule("b", argument="url"), rule())
    assert policy.sensitive_arguments(CALL) == frozenset({"to", "url"})
    assert engine(rule()).sensitive_arguments(CALL) == frozenset()


def test_flow_defaults_and_narrowing() -> None:
    defaults = PolicyDefaults()
    assert defaults.flow_settings().untrusted_flow == "escalate"
    assert defaults.unmarked_output == "untrusted"
    assert defaults.hook_taint_tools == ("WebFetch", "WebSearch")
    narrow = PolicyDefaults.model_validate({"flow_sinks": ["send", "high_impact"]})
    assert narrow.flow_settings().flow_sinks == {ImpactClass.SEND, ImpactClass.HIGH_IMPACT}
    for bad in (["send"], ["write", "send"], ["read", "write", "send", "high_impact"]):
        with pytest.raises(ValueError, match="flow_sinks"):
            PolicyDefaults.model_validate({"flow_sinks": bad})
    with pytest.raises(ValueError, match="hook_taint_tools"):
        PolicyDefaults.model_validate({"hook_taint_tools": ["Web Fetch"]})
