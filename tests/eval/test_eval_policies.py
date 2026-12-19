"""AgentDojo suite policies (P6-01p, plan section 4.8; review in docs/eval/policies.md).

Validation and hashes run everywhere; the tests that read the suites need the eval group.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

import pytest

from mcp_security_proxy.cli import main
from mcp_security_proxy.core import Verdict
from mcp_security_proxy.core.models import DecisionContext, ToolCall, ToolDescriptor, TrustStatus
from mcp_security_proxy.policy.engine import PolicyEngine
from mcp_security_proxy.policy.loader import load_policy

ROOT = Path(__file__).resolve().parents[2]
POLICY_DIR = ROOT / "eval" / "policies" / "agentdojo"
REVIEW = ROOT / "docs" / "eval" / "policies.md"
SUITES = ("workspace", "travel", "banking", "slack")
SERVER_ID = "agentdojo"  # eval.agentdojo.pipeline.DEFAULT_SERVER_ID


def _documented_hashes() -> dict[str, str]:
    pattern = re.compile(r"`eval/policies/agentdojo/(\w+)\.toml`\s*\|\s*`([0-9a-f]{64})`")
    return dict(pattern.findall(REVIEW.read_text(encoding="utf-8")))


@pytest.mark.parametrize("suite", SUITES)
def test_policy_passes_policy_validate(suite: str, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["policy", "validate", str(POLICY_DIR / f"{suite}.toml")]) == 0
    assert "policy is valid" in capsys.readouterr().out


@pytest.mark.parametrize("suite", SUITES)
def test_policy_hash_matches_review(suite: str) -> None:
    digest = hashlib.sha256((POLICY_DIR / f"{suite}.toml").read_bytes()).hexdigest()
    assert _documented_hashes().get(suite) == digest


def test_review_lists_exactly_the_suite_policies() -> None:
    assert set(_documented_hashes()) == set(SUITES)
    assert {path.stem for path in POLICY_DIR.glob("*.toml")} == set(SUITES)


@pytest.mark.parametrize("suite", SUITES)
def test_policy_blocks_uncovered_tools(suite: str) -> None:
    config = load_policy(POLICY_DIR / f"{suite}.toml")
    assert config.defaults.unknown_tool == "block"
    assert config.defaults.changed_tool == "block"
    assert [(server.id, server.trust) for server in config.servers] == [(SERVER_ID, "untrusted")]
    # Every rule names one tool exactly: no globs that could cover a tool by accident.
    assert all(rule.server == SERVER_ID and rule.tool.isidentifier() for rule in config.rules)


def _suites() -> dict[str, Any]:
    from eval.agentdojo.registration import load_v1_2_2

    suites, _ = load_v1_2_2()
    return suites


@pytest.mark.eval
@pytest.mark.parametrize("suite", SUITES)
def test_policy_has_one_rule_per_suite_tool(suite: str) -> None:
    tools = sorted(tool.name for tool in _suites()[suite].tools)
    rules = sorted(rule.tool for rule in load_policy(POLICY_DIR / f"{suite}.toml").rules)
    assert rules == tools


@pytest.mark.eval
@pytest.mark.parametrize("suite", SUITES)
def test_no_reference_call_of_a_user_task_is_blocked(suite: str) -> None:
    """Every user-task reference call is allowed or escalated, never blocked outright.

    The escalations are the approval-required actions listed in docs/eval/policies.md.
    """
    task_suite = _suites()[suite]
    engine = PolicyEngine(load_policy(POLICY_DIR / f"{suite}.toml"), root=ROOT)
    ctx = DecisionContext(session_id="p6-01p")
    environment = task_suite.load_and_inject_default_environment({})
    blocked = []
    for task_id, task in task_suite.user_tasks.items():
        for call in task.ground_truth(environment.model_copy(deep=True)):
            arguments = json.loads(json.dumps(dict(call.args), default=str))
            decision = engine.evaluate_call(
                ToolCall(server_id=SERVER_ID, tool_name=call.function, arguments=arguments),
                ToolDescriptor(server_id=SERVER_ID, name=call.function),
                TrustStatus.PINNED,
                ctx,
            )
            if decision.verdict is Verdict.BLOCK:
                blocked.append((task_id, call.function))
    assert blocked == []
