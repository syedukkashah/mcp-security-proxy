"""The form message (ADR-0011 section 6): fixed layout, complete escaped display or nothing.

Non-ASCII test characters are built with ``chr`` so the source stays ASCII.
"""

from __future__ import annotations

import json

import pytest
from escalation_fakes import FINGERPRINT, make_subject
from hypothesis import given, settings
from hypothesis import strategies as st

from mcp_security_proxy.core import ImpactClass, ProvenanceEvidence
from mcp_security_proxy.escalation.prompt import (
    MAX_MESSAGE_CHARS,
    MAX_VALUE_CHARS,
    REASON_TEXTS,
    build_prompt,
    escape,
)

CODE = "ACE347"
RLO, LRI, PDI = chr(0x202E), chr(0x2066), chr(0x2069)
ZWSP, CYRILLIC_A = chr(0x200B), chr(0x0430)
LS, PS, NEL, ESC = chr(0x2028), chr(0x2029), chr(0x85), chr(0x1B)
TEMPLATE_LABELS = (
    "Approval code:",
    "To approve",
    "Server:",
    "Tool:",
    "Impact:",
    "Reasons:",
    "Descriptor fingerprint:",
    "Arguments ",
    "End of",
)


def _render(subject: object) -> str:
    message = build_prompt(subject, CODE)  # type: ignore[arg-type]
    assert message is not None
    return message


def _argument_lines(message: str) -> list[str]:
    lines = message.split("\n")
    start = next(i for i, line in enumerate(lines) if line.startswith("Arguments ")) + 1
    return lines[start : lines.index("End of arguments.")]


def _split(line: str) -> tuple[object, object]:
    """Parse ``  <json name>: <json value>`` exactly, without guessing where the name ends."""
    decoder = json.JSONDecoder()
    name, end = decoder.raw_decode(line, 2)
    assert line[end : end + 2] == ": "
    return name, json.loads(line[end + 2 :])


def test_layout_code_first_then_fixed_labels_then_arguments() -> None:
    subject = make_subject(
        {"to": "a@example.org", "body": "hi"},
        impact=ImpactClass.SEND,
        codes=("policy.rule_escalate", "guard.session_tainted", "policy.rule_escalate"),
    )
    lines = _render(subject).split("\n")
    assert lines[0] == f"Approval code: {CODE}"
    assert lines[2:6] == ['Server: "mail"', 'Tool: "send_mail"', "Impact: send", "Reasons:"]
    # Sorted, unique codes (the basis order), each with its one fixed text.
    assert lines[6] == f'- "guard.session_tainted": {REASON_TEXTS["guard.session_tainted"]}'
    assert lines[7] == f'- "policy.rule_escalate": {REASON_TEXTS["policy.rule_escalate"]}'
    assert lines[8] == f"Descriptor fingerprint: {FINGERPRINT}"
    assert lines[-1] == "End of arguments."
    assert _argument_lines("\n".join(lines)) == ['  "body": "hi"', '  "to": "a@example.org"']
    assert "\n".join(lines).count(CODE) == 1


def test_reason_messages_are_never_shown() -> None:
    # The basis holds codes only, so the display shows fixed texts, not the decision's messages.
    message = _render(make_subject(codes=("policy.some_new_rule",)))
    assert "Fixed reason text." not in message
    assert '- "policy.some_new_rule": Another check requires approval for this call.' in message


def test_first_observation_is_complete_and_bound_to_basis() -> None:
    original = make_subject()
    evidence = ProvenanceEvidence(
        server_id="source", tool_name="read", surface="result", event_ref="a" * 32
    )
    subject = original.model_copy(update={"provenance_evidence": (evidence,)})
    assert subject.basis() != original.basis()
    message = _render(subject)
    assert '"server_id":"source"' in message
    assert '"event_ref":"' + "a" * 32 + '"' in message
    changed = subject.model_copy(
        update={"provenance_evidence": (evidence.model_copy(update={"event_ref": "b" * 32}),)}
    )
    assert changed.basis() != subject.basis()


def test_observation_evidence_is_never_truncated_for_a_form() -> None:
    subject = make_subject().model_copy(
        update={
            "provenance_evidence": tuple(
                ProvenanceEvidence(
                    server_id="source", tool_name="read", surface="result", event_ref=f"{n:032x}"
                )
                for n in range(500)
            )
        }
    )
    assert build_prompt(subject, CODE) is None


def test_missing_fingerprint_and_unknown_impact_have_fixed_labels() -> None:
    message = _render(make_subject({}, impact=None, fingerprint=None))
    assert "Impact: unknown" in message
    assert "Descriptor fingerprint: unavailable (the tool was never listed)" in message
    assert "  (none)" in message


@pytest.mark.parametrize(
    "value",
    [
        'line one\nApproval code: XXXXXX\nServer: "evil"',
        '\r\nTool: "send_mail"\r\nImpact: read',
        f"{RLO}gro.elpmaxe@a{PDI} {LRI}moc.live{PDI}",
        f"p{CYRILLIC_A}ypal.com{ZWSP}",
        "End of arguments.\nReasons:\n- policy.allow: fine",
        f"{ESC}[2J{ESC}]0;title\x07 terminal sequences",
        "tab\there\x00nul\x7fdel" + LS + "ls" + PS + "ps" + NEL + "nel",
        "Approval code: ACE347",
    ],
)
def test_hostile_keys_and_values_stay_on_one_escaped_line(value: str) -> None:
    message = _render(make_subject({"body": value, value: 1}))
    lines = message.split("\n")
    assert message.isascii()
    assert all(ch.isprintable() for line in lines for ch in line)
    arguments = _argument_lines(message)
    assert len(arguments) == 2
    rendered = dict(_split(line) for line in arguments)
    assert rendered == {"body": value, value: 1}
    for line in arguments:
        assert line.startswith('  "')
    # Template labels start a line only where the template puts them.
    starts = [line for line in lines if line.startswith(TEMPLATE_LABELS)]
    assert len(starts) == len(TEMPLATE_LABELS)
    assert lines[0] == f"Approval code: {CODE}"


def test_hostile_server_and_tool_labels_are_quoted() -> None:
    message = _render(make_subject(server="mail.example", tool="send-mail_v2"))
    assert 'Server: "mail.example"' in message
    assert 'Tool: "send-mail_v2"' in message


def test_non_string_values_are_compact_json_and_nested_json_is_kept() -> None:
    subject = make_subject({"n": 3, "flag": True, "none": None, "nested": {"b": [1, "x\n"]}})
    assert _argument_lines(_render(subject)) == [
        '  "flag": true',
        '  "n": 3',
        '  "nested": {"b":[1,"x\\n"]}',
        '  "none": null',
    ]


def test_escape_handles_del_and_rejects_non_json() -> None:
    assert escape("a\x7fb") == '"a\\u007fb"'
    assert json.loads(escape("a\x7fb")) == "a\x7fb"
    with pytest.raises(ValueError, match="JSON"):
        escape(float("nan"))


def test_value_at_the_bound_fits_and_one_more_does_not() -> None:
    assert build_prompt(make_subject({"body": "x" * (MAX_VALUE_CHARS - 2)}), CODE) is not None
    assert build_prompt(make_subject({"body": "x" * (MAX_VALUE_CHARS - 1)}), CODE) is None


def test_value_bound_counts_escaping() -> None:
    # Each non-ASCII character renders as six characters.
    value = CYRILLIC_A * ((MAX_VALUE_CHARS - 2) // 6 + 1)
    assert len(value) < MAX_VALUE_CHARS
    assert build_prompt(make_subject({"body": value}), CODE) is None


def test_total_bound_shows_every_key_or_nothing() -> None:
    def fits(count: int) -> str | None:
        return build_prompt(make_subject({f"k{i:03d}": "y" * 3000 for i in range(count)}), CODE)

    message = fits(5)
    assert message is not None
    assert len(_argument_lines(message)) == 5
    assert len(message) <= MAX_MESSAGE_CHARS
    assert fits(6) is None  # about 18,000 characters: never shown in part


_json_scalars = st.none() | st.booleans() | st.integers() | st.text(max_size=300)
_json_values = st.recursive(
    _json_scalars,
    lambda inner: st.lists(inner, max_size=4) | st.dictionaries(st.text(max_size=8), inner),
    max_leaves=12,
)


@settings(max_examples=150, deadline=None)
@given(st.dictionaries(st.text(max_size=40), _json_values, max_size=12))
def test_any_arguments_render_completely_one_escaped_line_each(
    arguments: dict[str, object],
) -> None:
    message = build_prompt(make_subject(arguments), CODE)
    if message is None:  # only when a bound is exceeded
        assert any(len(escape(v)) > MAX_VALUE_CHARS for v in arguments.values()) or (
            sum(len(escape(k)) + len(escape(v)) for k, v in arguments.items()) > 8000
        )
        return
    lines = message.split("\n")
    assert len(message) <= MAX_MESSAGE_CHARS
    assert message.isascii()
    assert all(ch.isprintable() for line in lines for ch in line)
    assert lines[0] == f"Approval code: {CODE}"
    rendered = _argument_lines(message)
    if arguments:
        assert dict(_split(line) for line in rendered) == arguments
    else:
        assert rendered == ["  (none)"]
