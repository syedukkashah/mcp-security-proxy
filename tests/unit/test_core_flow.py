from __future__ import annotations

import pytest

from mcp_security_proxy.core.flow import MAX_FLOW_DEPTH, free_text_arguments

SCHEMA = {
    "type": "object",
    "properties": {
        "to": {"type": "string"},
        "body": {"type": "string"},
        "priority": {"type": "string", "enum": ["low", "high"]},
        "kind": {"const": "note"},
        "count": {"type": "integer"},
        "labels": {"type": "array"},
        "meta": {"type": "object"},
    },
}


@pytest.mark.parametrize(
    ("arguments", "declared", "expected"),
    [
        ({"body": "hello"}, (), ("body",)),
        ({"to": "a@b.example"}, ("to",), ()),  # judged by the scope layer
        ({"to": "a@b.example", "body": "x"}, ("to",), ("body",)),
        ({"priority": "high"}, (), ()),
        ({"priority": "urgent"}, (), ("priority",)),  # not one of the enum values
        ({"kind": "note"}, (), ()),
        ({"kind": "other"}, (), ("kind",)),
        ({"count": 3}, (), ()),
        ({"count": None}, (), ()),
        ({"labels": [1, 2, True]}, (), ()),
        ({"labels": ["x"]}, (), ("labels",)),
        ({"meta": {}}, (), ()),
        ({"meta": {"a": 1}}, (), ("meta",)),  # an object key is a string
        ({"evil@x.example": 1}, (), ("evil@x.example",)),  # name outside the schema
        ({"to": ["a@b.example"]}, ("to",), ("to",)),  # declared but not a string
        ({"extra": "x"}, ("extra",), ()),  # declared, outside the schema
    ],
)
def test_free_text(
    arguments: dict[str, object], declared: tuple[str, ...], expected: tuple[str, ...]
) -> None:
    assert free_text_arguments(arguments, SCHEMA, declared) == expected


def test_unknown_schema_makes_every_undeclared_argument_free_text() -> None:
    assert free_text_arguments({"count": 1, "to": "a"}, None, ("to",)) == ("count",)
    assert free_text_arguments({"count": 1}, {"properties": "bad"}, ()) == ("count",)


def test_enum_values_must_be_strings_to_match() -> None:
    schema = {"properties": {"p": {"enum": [1, "1"]}, "q": {"enum": "low"}}}
    assert free_text_arguments({"p": "1", "q": "low"}, schema, ()) == ("q",)


def test_bounds_fail_closed() -> None:
    deep: object = 1
    for _ in range(MAX_FLOW_DEPTH + 2):
        deep = [deep]
    wide = [0] * 20_000
    schema = {"properties": {"deep": {}, "wide": {}}}
    assert free_text_arguments({"deep": deep, "wide": wide}, schema, ()) == ("deep", "wide")


def test_flow_evidence_is_not_part_of_the_approval_basis() -> None:
    from mcp_security_proxy.core import (
        ApprovalSubject,
        Decision,
        DecisionLayer,
        FlowAssessment,
        FlowEvidence,
        FlowTaint,
        Reason,
        ToolCall,
        Verdict,
    )

    call = ToolCall(server_id="issues", tool_name="comment", arguments={"body": "x"})
    decision = Decision(
        verdict=Verdict.ESCALATE,
        layer=DecisionLayer.FLOW,
        reasons=(Reason(code="flow.untrusted_to_sink", message="untrusted content to a sink"),),
    )
    plain = ApprovalSubject(call=call, decision=decision, descriptor_fingerprint=None)
    evidence = FlowEvidence(
        assessment=FlowAssessment(state=FlowTaint.SESSION), free_text=("body",), named=("to",)
    )
    flowed = plain.model_copy(update={"flow": evidence})
    assert plain.basis() == flowed.basis()
