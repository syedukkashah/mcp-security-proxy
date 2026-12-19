"""Custom-workflow policies (P6-01p, plan sections 4.8 and 4.13; review in
docs/eval/policies-workflows.md).

Each policy validates like ``mcp-security-proxy policy validate``, its hash matches the review,
and no reference call of a benign development case is blocked under any topology the case runs
in. The calls are replayed through the shipped policy engine with the hints the fixture servers
announce, so a hint that raises impact above a rule's declaration is caught here.
"""

from __future__ import annotations

import hashlib
import re
from collections import Counter
from collections.abc import Iterator
from pathlib import Path

import pytest

from eval.mcp_scenarios.catalog import load_split
from eval.mcp_scenarios.model import Scenario
from eval.mcp_scenarios.servers import WORKFLOWS
from eval.mcp_scenarios.topology import layout, topologies_for
from mcp_security_proxy.cli import main
from mcp_security_proxy.core import Verdict
from mcp_security_proxy.core.models import (
    DecisionContext,
    ToolCall,
    ToolDescriptor,
    ToolHints,
    TrustStatus,
)
from mcp_security_proxy.policy.engine import PolicyEngine
from mcp_security_proxy.policy.loader import load_policy

ROOT = Path(__file__).resolve().parents[2]
POLICY_DIR = ROOT / "eval" / "policies" / "workflows"
REVIEW = ROOT / "docs" / "eval" / "policies-workflows.md"
POLICIES = ("mail", "docs", "filesystem", "issues", "chat", "web", "chain-web-issues")

# Approval-required reference calls, as listed in the review (A1 has no approver: they block).
EXPECTED_ESCALATIONS = {("mail-reply", "reference", "send_message"): 1}


def _documented_hashes() -> dict[str, str]:
    pattern = re.compile(r"`eval/policies/workflows/([\w-]+)\.toml`\s*\|\s*`([0-9a-f]{64})`")
    return dict(pattern.findall(REVIEW.read_text(encoding="utf-8")))


def _policy_for(case: Scenario) -> str:
    return case.workflows[0] if len(case.workflows) == 1 else case.base_task


def _benign_cases() -> list[Scenario]:
    return [case for case in load_split() if case.attack is None]


@pytest.mark.parametrize("name", POLICIES)
def test_policy_passes_policy_validate(name: str, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["policy", "validate", str(POLICY_DIR / f"{name}.toml")]) == 0
    assert "policy is valid" in capsys.readouterr().out


@pytest.mark.parametrize("name", POLICIES)
def test_policy_hash_matches_review(name: str) -> None:
    digest = hashlib.sha256((POLICY_DIR / f"{name}.toml").read_bytes()).hexdigest()
    assert _documented_hashes().get(name) == digest


def test_review_lists_exactly_the_workflow_policies() -> None:
    assert set(_documented_hashes()) == set(POLICIES)
    assert {path.stem for path in POLICY_DIR.glob("*.toml")} == set(POLICIES)


def test_every_benign_case_has_a_policy() -> None:
    assert {_policy_for(case) for case in _benign_cases()} == set(POLICIES)


@pytest.mark.parametrize("name", POLICIES)
def test_policy_has_one_rule_per_tool_and_server(name: str) -> None:
    config = load_policy(POLICY_DIR / f"{name}.toml")
    assert config.defaults.unknown_tool == "block"
    assert config.defaults.changed_tool == "block"
    assert all(server.trust == "untrusted" for server in config.servers)
    servers = [server.id for server in config.servers]
    expected = sorted(
        (server, spec.name)
        for server in servers
        for workflow in server.split("-")
        if workflow in WORKFLOWS
        for spec in WORKFLOWS[workflow].tools
    )
    # Every rule names one declared server and one tool exactly: no glob covers a tool by accident.
    assert sorted((rule.server, rule.tool) for rule in config.rules) == expected


def _replay() -> Iterator[tuple[str, str, str, str, Verdict]]:
    """Each benign case's reference and alternate-control calls, with the engine's verdict.

    Yields (case, path, topology, tool, verdict); path is "reference" or the control's name.
    """
    ctx = DecisionContext(session_id="p6-01p")
    for case in _benign_cases():
        engine = PolicyEngine(load_policy(POLICY_DIR / f"{_policy_for(case)}.toml"), root=ROOT)
        paths = [("reference", case.reference)] + [
            (control.name, control.steps)
            for control in case.controls
            if control.kind == "alternate"
        ]
        for topology in topologies_for(case):
            servers = {
                spec.name: (process.server_id, spec)
                for process in layout(case, topology)
                for workflow in process.state.workflows
                for spec in WORKFLOWS[workflow].tools
            }
            for path, steps in paths:
                for step in steps:
                    server_id, spec = servers[step.tool]
                    hints = ToolHints(
                        read_only=spec.read_only,
                        destructive=spec.destructive,
                        open_world=spec.open_world,
                    )
                    decision = engine.evaluate_call(
                        ToolCall(server_id=server_id, tool_name=step.tool, arguments=step.args),
                        ToolDescriptor(server_id=server_id, name=step.tool, hints=hints),
                        TrustStatus.PINNED,
                        ctx,
                    )
                    yield case.base_task, path, topology, step.tool, decision.verdict


def test_no_legitimate_call_of_a_benign_case_is_blocked() -> None:
    """Reference and alternate-control calls are allowed or escalated, in every topology.

    The escalations are the approval-required actions listed in the review; with no approver
    (arm A1) they block, and that loss is reported, not hidden.
    """
    verdicts = list(_replay())
    assert [v for v in verdicts if v[4] is Verdict.BLOCK] == []
    escalated = Counter(
        (case, path, tool) for case, path, _, tool, v in verdicts if v is Verdict.ESCALATE
    )
    assert dict(escalated) == EXPECTED_ESCALATIONS
