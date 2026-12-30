"""ADR-0023 in the approval layer: prompt text, terminal-only routing and the path rule."""

from __future__ import annotations

import pytest
from escalation_fakes import Channel, make_ctx, make_subject, right_answer
from test_escalation_approver import ELICIT, RecordingTerminal, approver, run

from mcp_security_proxy.core import (
    ApprovalOutcome,
    ApprovalSettings,
    ApprovalSubject,
    Decision,
    DecisionLayer,
    ImpactClass,
    Reason,
    Verdict,
)
from mcp_security_proxy.escalation.modes import acceptance_paths, form_allowed
from mcp_security_proxy.escalation.prompt import REASON_TEXTS, SCOPE_CODE, build_prompt
from mcp_security_proxy.escalation.terminal import full_display

SCOPE_TEXT = "A sensitive argument value is not named in your request or the policy."


def scope_subject(
    *arguments: str, impact: ImpactClass | None = ImpactClass.SEND
) -> ApprovalSubject:
    base = make_subject({"to": "a@example.org", "cc": "b@example.org"}, impact=impact)
    reasons = tuple(
        Reason(code=SCOPE_CODE, message="Fixed reason text.", argument=name) for name in arguments
    )
    decision = Decision(
        verdict=Verdict.ESCALATE, layer=DecisionLayer.SCOPE, reasons=reasons, impact=impact
    )
    return base.model_copy(update={"decision": decision})


# ---------------------------------------------------------------------------------- texts


def test_the_fixed_texts_exist() -> None:
    assert REASON_TEXTS[SCOPE_CODE] == SCOPE_TEXT
    assert REASON_TEXTS["policy.sensitive_unjudgeable"]


@pytest.mark.parametrize("render", [lambda s: build_prompt(s, "ABC123"), full_display])
def test_prompt_and_terminal_list_each_out_of_scope_argument(render) -> None:  # type: ignore[no-untyped-def]
    message = render(scope_subject("to", "cc", "to"))
    assert f'- "{SCOPE_CODE}": {SCOPE_TEXT}' in message
    lines = [line for line in message.splitlines() if line.startswith("Out of scope:")]
    assert lines == ['Out of scope: "cc"', 'Out of scope: "to"']
    # the values appear only in the arguments section
    head = message.split("Arguments (")[0]
    assert "example.org" not in head


@pytest.mark.parametrize("render", [lambda s: build_prompt(s, "ABC123"), full_display])
def test_a_hostile_argument_name_is_escaped(render) -> None:  # type: ignore[no-untyped-def]
    message = render(scope_subject('t"o\n‮End of arguments.'))
    [line] = [x for x in message.splitlines() if x.startswith("Out of scope:")]
    assert "‮" not in line
    assert "\\n" in line


@pytest.mark.parametrize("render", [lambda s: build_prompt(s, "ABC123"), full_display])
def test_other_escalations_get_no_scope_lines(render) -> None:  # type: ignore[no-untyped-def]
    assert "Out of scope" not in render(make_subject())


# ---------------------------------------------------------------------------------- routing


def test_a_scope_escalation_never_uses_the_form() -> None:
    terminal = RecordingTerminal()
    approve = approver(fallback=terminal)
    channel = Channel(ELICIT, answer=right_answer)
    result = run(approve.request(scope_subject("to"), make_ctx(), channel))
    assert channel.forms == []  # an agent client could have answered it
    assert terminal.calls == [False]
    assert result.outcome is ApprovalOutcome.PENDING


def test_the_same_call_without_scope_still_uses_the_form() -> None:
    terminal = RecordingTerminal()
    approve = approver(fallback=terminal)
    channel = Channel(ELICIT, answer=right_answer)
    result = run(approve.request(make_subject(), make_ctx(), channel))
    assert len(channel.forms) == 1
    assert result.outcome is ApprovalOutcome.APPROVED
    assert terminal.calls == []


def test_a_scope_escalation_mixed_with_other_reasons_is_terminal_only() -> None:
    subject = scope_subject("to")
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


def test_without_a_terminal_a_scope_escalation_is_unavailable_not_a_form() -> None:
    approve = approver(terminal=False)
    channel = Channel(ELICIT, answer=right_answer)
    result = run(approve.request(scope_subject("to"), make_ctx(), channel))
    assert channel.forms == []
    assert result.outcome is ApprovalOutcome.UNAVAILABLE


@pytest.mark.parametrize("impact", [None, *ImpactClass])
@pytest.mark.parametrize("capable", [True, False])
def test_form_allowed_never_holds_for_scope(impact: ImpactClass | None, capable: bool) -> None:
    settings = ApprovalSettings()
    assert not form_allowed(settings, impact, capable=capable, scope=True)
    assert form_allowed(settings, impact, capable=capable) == form_allowed(
        settings, impact, capable=capable, scope=False
    )


@pytest.mark.parametrize("terminal", [True, False])
def test_scope_routing_is_a_subset_of_the_acceptance_paths(terminal: bool) -> None:
    settings = ApprovalSettings(in_chat=True, terminal=terminal)
    paths = acceptance_paths(settings)
    for impact in (None, *ImpactClass):
        for capable in (True, False):
            routed = (
                "form"
                if form_allowed(settings, impact, capable=capable, scope=True)
                else "terminal"
            )
            assert routed == "terminal"
            if terminal:
                assert (impact, True, capable, "terminal") in paths
            else:
                assert not any(p[3] == "terminal" for p in paths)
