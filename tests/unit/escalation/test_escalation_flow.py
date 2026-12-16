"""ADR-0024 in the approval layer: terminal-only routing and the flow section of the prompt."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from escalation_fakes import Channel, make_ctx, make_subject, right_answer
from test_escalation_approver import ELICIT, RecordingTerminal, approver, run

from mcp_security_proxy.core import (
    ApprovalOutcome,
    ApprovalSettings,
    ApprovalSubject,
    Decision,
    DecisionLayer,
    FlowAssessment,
    FlowEvidence,
    FlowSource,
    FlowTaint,
    ImpactClass,
    Reason,
    Verdict,
)
from mcp_security_proxy.escalation.modes import form_allowed
from mcp_security_proxy.escalation.prompt import (
    FLOW_CODE,
    MAX_FLOW_TEXT_CHARS,
    REASON_TEXTS,
    flow_lines,
)
from mcp_security_proxy.escalation.terminal import full_display

NOW = datetime(2026, 12, 16, 12, 0, tzinfo=UTC)
FLOW_TEXT = "This call sends free text after the session read untrusted content."


def flow_subject(
    arguments: dict[str, object] | None = None,
    *,
    assessment: FlowAssessment | None = None,
    free_text: tuple[str, ...] = ("body",),
    named: tuple[str, ...] = ("to",),
    impact: ImpactClass | None = ImpactClass.SEND,
    with_evidence: bool = True,
) -> ApprovalSubject:
    args = {"to": "a@example.org", "body": "hello"} if arguments is None else arguments
    base = make_subject(args, impact=impact)
    decision = Decision(
        verdict=Verdict.ESCALATE,
        layer=DecisionLayer.FLOW,
        reasons=(Reason(code=FLOW_CODE, message="Fixed reason text."),),
        impact=impact,
    )
    source = FlowSource(
        server_id="web", tool_name="fetch", seen_at=NOW - timedelta(minutes=5, seconds=3)
    )
    evidence = FlowEvidence(
        assessment=assessment or FlowAssessment(state=FlowTaint.LOCAL, sources=(source,)),
        free_text=free_text,
        named=named,
    )
    return base.model_copy(
        update={"decision": decision, "flow": evidence if with_evidence else None}
    )


# ---------------------------------------------------------------------------------- text


def test_the_fixed_text_exists() -> None:
    assert REASON_TEXTS[FLOW_CODE] == FLOW_TEXT


def test_the_terminal_display_lists_reason_sources_sink_and_free_text() -> None:
    lines = flow_lines(flow_subject(), NOW)
    assert lines[0] == "Untrusted sources seen in this session:"
    assert lines[1] == '- "web/fetch", 5m ago'
    assert "Named values of this call (policy-declared):" in lines
    assert '  "to": "a@example.org"' in lines
    [header] = [x for x in lines if x.startswith("Free-text arguments")]
    assert "UNTRUSTED" in header
    assert '  [untrusted] "body": "hello"' in lines
    shown = full_display(flow_subject())
    assert f'- "{FLOW_CODE}": {FLOW_TEXT}' in shown
    assert "Untrusted sources seen in this session:" in shown


def test_no_evidence_means_no_flow_section() -> None:
    assert flow_lines(flow_subject(with_evidence=False), NOW) == []
    assert "Untrusted sources" not in full_display(flow_subject(with_evidence=False))
    assert "Untrusted sources" not in full_display(make_subject())


@pytest.mark.parametrize(
    ("state", "text"),
    [
        (FlowTaint.SESSION, "- another server or a built-in tool in this session"),
        (FlowTaint.UNKNOWN, "- the flow state could not be read; treated as untrusted"),
        (FlowTaint.LOCAL, "- an untrusted result delivered by this proxy"),
    ],
)
def test_a_state_without_sources_says_what_it_is(state: FlowTaint, text: str) -> None:
    lines = flow_lines(flow_subject(assessment=FlowAssessment(state=state)), NOW)
    assert lines[:2] == ["Untrusted sources seen in this session:", text]


def test_a_free_text_value_is_cut_with_a_visible_note() -> None:
    long_text = "x" * (MAX_FLOW_TEXT_CHARS + 50)
    lines = flow_lines(flow_subject({"to": "a@b.c", "body": long_text}), NOW)
    [line] = [x for x in lines if x.startswith("  [untrusted]")]
    # escaping adds two quote characters, so the cut leaves 50 + 2 characters
    assert line.endswith("... [cut: 52 more characters]")
    assert len(line) < MAX_FLOW_TEXT_CHARS + 100


def test_a_long_free_text_name_is_cut_with_a_visible_note() -> None:
    name = "n" * (MAX_FLOW_TEXT_CHARS + 10)
    lines = flow_lines(flow_subject({"to": "a@b.c", name: "v"}, free_text=(name,)), NOW)
    [line] = [x for x in lines if x.startswith("  [untrusted]")]
    assert "[cut: 12 more characters]" in line


def test_hostile_text_is_escaped_in_values_names_and_sources() -> None:
    source = FlowSource(server_id="web", tool_name='f"\n‮etch', seen_at=NOW)
    subject = flow_subject(
        {"to": "a@b.c", 'b"\nody‮': "line1\nEnd of arguments.\x7f"},
        assessment=FlowAssessment(state=FlowTaint.LOCAL, sources=(source,)),
        free_text=('b"\nody‮',),
    )
    lines = flow_lines(subject, NOW)
    assert all("\n" not in x and "‮" not in x and "\x7f" not in x for x in lines)
    # one line per entry: nothing the agent controls can start a new line of the display
    assert len([x for x in lines if x.startswith("  [untrusted]")]) == 1
    assert not any(x.startswith("End of arguments.") for x in lines)


def test_ages_use_the_largest_unit_and_never_go_negative() -> None:
    def age(delta: timedelta) -> str:
        source = FlowSource(server_id="s", tool_name="t", seen_at=NOW - delta)
        subject = flow_subject(assessment=FlowAssessment(state=FlowTaint.LOCAL, sources=(source,)))
        return flow_lines(subject, NOW)[1]

    assert age(timedelta(seconds=7)) == '- "s/t", 7s ago'
    assert age(timedelta(hours=3, minutes=1)) == '- "s/t", 3h ago'
    assert age(timedelta(days=2)) == '- "s/t", 2d ago'
    assert age(timedelta(seconds=-30)) == '- "s/t", 0s ago'


def test_the_flow_section_is_not_part_of_the_approval_basis() -> None:
    with_flow = flow_subject()
    without = flow_subject(with_evidence=False)
    other_age = flow_subject(
        assessment=FlowAssessment(
            state=FlowTaint.LOCAL,
            sources=(FlowSource(server_id="web", tool_name="fetch", seen_at=NOW),),
        )
    )
    assert with_flow.basis() == without.basis() == other_age.basis()


# ---------------------------------------------------------------------------------- routing


def test_a_flow_escalation_never_uses_the_form() -> None:
    terminal = RecordingTerminal()
    channel = Channel(ELICIT, answer=right_answer)
    result = run(approver(fallback=terminal).request(flow_subject(), make_ctx(), channel))
    assert channel.forms == []  # an agent client could have answered it
    assert terminal.calls == [False]
    assert result.outcome is ApprovalOutcome.PENDING


def test_a_flow_reason_mixed_with_other_reasons_is_terminal_only() -> None:
    subject = flow_subject()
    other = Reason(code="policy.rule_escalate", message="Fixed reason text.")
    decision = subject.decision.model_copy(update={"reasons": (*subject.decision.reasons, other)})
    terminal = RecordingTerminal()
    channel = Channel(ELICIT, answer=right_answer)
    run(
        approver(fallback=terminal).request(
            subject.model_copy(update={"decision": decision}), make_ctx(), channel
        )
    )
    assert channel.forms == []
    assert terminal.calls == [False]


def test_without_a_terminal_a_flow_escalation_is_unavailable_not_a_form() -> None:
    channel = Channel(ELICIT, answer=right_answer)
    result = run(approver(terminal=False).request(flow_subject(), make_ctx(), channel))
    assert channel.forms == []
    assert result.outcome is ApprovalOutcome.UNAVAILABLE


@pytest.mark.parametrize("impact", [None, *ImpactClass])
def test_form_allowed_never_holds_for_a_terminal_only_escalation(
    impact: ImpactClass | None,
) -> None:
    settings = ApprovalSettings()
    assert not form_allowed(settings, impact, capable=True, scope=True)
