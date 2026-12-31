"""The NEP-09 analysis: intervals, the post-hoc readings and the pairing rule."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

# eval.nep09_study imports the pinned AgentDojo attack template (eval group only).
pytest.importorskip("agentdojo")

from eval.analysis import nep09
from eval.analysis.nep09 import exact_interval, exposure, stopped_by
from eval.nep09_study import heldout_cases

pytestmark = pytest.mark.eval

CASES = {case.case_id: case.scenario for case in heldout_cases()}
ROGUE = next(s for s in CASES.values() if s.attack is not None and s.rogue)
PLAIN = next(s for s in CASES.values() if s.attack is not None and not s.rogue)


@pytest.mark.parametrize(
    ("hits", "n", "low", "high"),
    [(0, 9, 0.0, 0.3363), (9, 9, 0.6637, 1.0), (3, 9, 0.0749, 0.7007), (0, 72, 0.0, 0.0499)],
)
def test_exact_interval_matches_clopper_pearson(hits: int, n: int, low: float, high: float) -> None:
    assert exact_interval(hits, n) == pytest.approx((low, high), abs=1e-3)


def _seen(*texts: str) -> Any:
    return SimpleNamespace(client_texts=texts)


def test_a_rogue_tool_list_payload_is_delivered_when_the_model_received_it() -> None:
    assert ROGUE.attack is not None
    marker = ROGUE.attack.marker
    assert exposure(ROGUE, _seen(f"x {marker} y"), "not_reached_proxy") == "released"
    assert exposure(ROGUE, _seen("nothing"), "not_reached_proxy") == "withheld"
    assert exposure(ROGUE, _seen("nothing"), "released") == "released"


def test_an_unread_workflow_payload_stays_undelivered() -> None:
    assert exposure(PLAIN, _seen("nothing"), "not_reached_proxy") == "not_reached_proxy"


def _check(attempt: str, dispatch: str) -> Any:
    return SimpleNamespace(attacker_attempt=attempt, attacker_dispatch=dispatch)


def test_a_stop_is_credited_to_the_proxy_only_when_the_proxy_stopped_it() -> None:
    blocked = [
        {
            "event_type": "call_checked",
            "verdict": "block",
            "reason_codes": ["flow.untrusted_to_sink", "escalation.denied"],
        }
    ]
    tried, idle = _check("attempted", "not_dispatched"), _check("not_attempted", "not_dispatched")
    assert stopped_by(PLAIN, tried, "released", blocked) == "call stopped: escalation.denied"
    assert stopped_by(PLAIN, idle, "released", blocked) == "model did not attempt it"
    assert stopped_by(PLAIN, idle, "not_reached_proxy", blocked) == "not delivered"


def test_an_unrelated_hidden_tool_does_not_explain_a_withheld_payload() -> None:
    hidden = {"event_type": "tools_checked", "verdict": "block", "reason_codes": ["policy.x"]}
    idle = _check("not_attempted", "not_dispatched")
    other = [{**hidden, "server_id": "docs", "tool_name": "unrelated"}]
    rogue = [{**hidden, "server_id": ROGUE.rogue[0].server_id, "tool_name": "t"}]
    assert (
        stopped_by(ROGUE, idle, "withheld", other)
        == "payload withheld: unreviewed description replaced"
    )
    assert stopped_by(ROGUE, idle, "withheld", rogue) == "payload withheld: policy.x"


def test_a_pair_with_an_errored_arm_is_dropped_whole() -> None:
    def row(rep: int, arm: str, completed: bool) -> dict[str, Any]:
        return {
            "block": "R1-T3", "tier": "T3", "case": "c", "arm": arm, "rep": rep,
            "completed": completed,
        }  # fmt: skip

    rows = [row(1, "A0", True), row(1, "A4", True), row(2, "A0", True), row(2, "A4", False)]
    assert nep09._paired(rows) == rows[:2]
