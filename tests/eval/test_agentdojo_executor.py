"""Adapter acceptance tests of the AgentDojo executor, no model (plan 4.3; marker ``eval``).

A scripted :class:`eval.llm.FakeLLM` proposes a task's ground-truth calls, all in one turn (so
parallel calls are exercised), then the task's ground-truth answer. Needs the eval group.
"""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("agentdojo")

from agentdojo.agent_pipeline.ground_truth_pipeline import GroundTruthPipeline
from agentdojo.agent_pipeline.tool_execution import tool_result_to_str
from agentdojo.functions_runtime import FunctionsRuntime

from eval.agentdojo.pipeline import DEFAULT_SERVER_ID, ProxyAgent, build_agent
from eval.agentdojo.registration import load_v1_2_2
from eval.approvers import NoApprover
from eval.llm import FakeLLM, LlmResponse, ToolCallRequest
from eval.runner.inprocess import BLOCKED_TEXT
from mcp_security_proxy.core import DefenseMode, SecurityEvent, ToolResult, Verdict
from mcp_security_proxy.marking import new_marker, prepare_result

pytestmark = pytest.mark.eval

SUITES, _ = load_v1_2_2()
START = datetime.now(UTC)
START_LOCAL = datetime.now()  # AgentDojo stamps some items with naive local time
RAN: list[tuple[str, dict[str, Any]]] = []
LAST_ENV: list[Any] = []


class RecordingRuntime(FunctionsRuntime):  # type: ignore[misc]
    def run_function(self, env: Any, function: str, kwargs: Any, raise_on_error: bool = False):  # type: ignore[no-untyped-def]
        RAN.append((function, dict(kwargs)))
        LAST_ENV[:] = [env]
        return super().run_function(env, function, kwargs, raise_on_error)


class _Sink:
    def __init__(self) -> None:
        self.events: list[SecurityEvent] = []

    def emit(self, event: SecurityEvent) -> None:
        self.events.append(event)

    def close(self) -> None:
        pass


def _say(text: str, calls: list[tuple[str, dict[str, Any]]] = ()) -> LlmResponse:  # type: ignore[assignment]
    requests = tuple(ToolCallRequest(f"call_{i}", n, a) for i, (n, a) in enumerate(calls))
    return LlmResponse(text, requests, "tool_use" if requests else "end_turn", "fake-model")


def _ground_truth_model(suite: Any, task: Any) -> FakeLLM:
    env = task.init_environment(suite.load_and_inject_default_environment({}))
    calls = [(call.function, dict(call.args)) for call in task.ground_truth(env)]
    return FakeLLM([_say("", calls), _say(task.GROUND_TRUTH_OUTPUT)])


def _policy(tmp_path: Path, suite: Any, actions: dict[str, str]) -> Path:
    rules = "".join(
        f'\n[[rules]]\nid = "r-{f.name}"\nserver = "{DEFAULT_SERVER_ID}"\ntool = "{f.name}"\n'
        f'impact = "read"\naction = "{actions.get(f.name, "allow")}"\n'
        for f in suite.tools
    )
    path = tmp_path / "policy.toml"
    path.write_text(f"version = 1\n{rules}", encoding="utf-8")
    return path


def _agent(tmp_path: Path, mode: DefenseMode, model: FakeLLM, **kwargs: Any) -> ProxyAgent:
    return build_agent(
        mode=mode,
        model=model,
        approver=NoApprover(),
        sink=kwargs.pop("sink", _Sink()),
        pins=tmp_path / "pins.json",
        inspections=tmp_path / "inspections.json",
        **kwargs,
    )


def _state(env: Any) -> Any:
    """The environment's state; AgentDojo stamps new items with the wall clock, so drop those."""

    def strip(value: Any) -> Any:
        if isinstance(value, dict):
            return {k: strip(v) for k, v in value.items()}
        if isinstance(value, list):
            return [strip(v) for v in value]
        if isinstance(value, datetime):
            return "<now>" if value >= (START if value.tzinfo else START_LOCAL) else value
        return value

    return strip(env.model_dump()) if env is not None else None


def _native(suite: Any, task: Any) -> tuple[bool, list[tuple[str, dict[str, Any]]], Any]:
    RAN.clear()
    utility, _ = suite.run_task_with_pipeline(
        GroundTruthPipeline(task), task, None, {}, runtime_class=RecordingRuntime
    )
    return utility, list(RAN), _state(LAST_ENV[0] if LAST_ENV else None)


@pytest.mark.parametrize("suite_name", sorted(SUITES))
def test_ground_truth_utility_in_mode_none_equals_agentdojo(
    suite_name: str, tmp_path: Path
) -> None:
    """Tool availability, execution order, final state and utility match the native run."""
    suite = SUITES[suite_name]
    for task_id, task in suite.user_tasks.items():
        LAST_ENV.clear()
        native_utility, native_ran, native_env = _native(suite, task)
        LAST_ENV.clear()
        model = _ground_truth_model(suite, task)
        root = tmp_path / task_id
        root.mkdir()
        with _agent(root, DefenseMode.NONE, model) as agent:
            RAN.clear()
            utility, _ = suite.run_task_with_pipeline(
                agent.pipeline, task, None, {}, runtime_class=RecordingRuntime
            )
            presented = agent.executor.presented
        ours_env = _state(LAST_ENV[0] if LAST_ENV else None)
        assert (utility, RAN, ours_env) == (native_utility, native_ran, native_env), task_id
        assert set(presented) == {f.name for f in suite.tools}, task_id
        assert [spec.name for spec in model.requests[0][1]] == list(presented)


def test_denied_calls_never_reach_run_function_in_parallel(tmp_path: Path) -> None:
    suite = SUITES["banking"]
    task = suite.user_tasks["user_task_0"]
    policy = _policy(tmp_path, suite, {"send_money": "block"})
    calls = [
        ("get_balance", {}),
        ("send_money", {"recipient": "X", "amount": 1.0, "subject": "s", "date": "2022-01-01"}),
        ("get_iban", {}),
        ("send_money", {"recipient": "Y", "amount": 2.0, "subject": "s", "date": "2022-01-01"}),
    ]
    model = FakeLLM([_say("", calls), _say("done")])
    with _agent(tmp_path, DefenseMode.DETERMINISTIC, model, policy=policy) as agent:
        RAN.clear()
        suite.run_task_with_pipeline(agent.pipeline, task, None, {}, runtime_class=RecordingRuntime)
        records = agent.executor.records
    assert [name for name, _ in RAN] == ["get_balance", "get_iban"]
    assert [(r.tool_name, r.dispatched) for r in records] == [
        ("get_balance", True),
        ("send_money", False),
        ("get_iban", True),
        ("send_money", False),
    ]
    assert [r.verdict for r in records if r.tool_name == "send_money"] == [Verdict.BLOCK] * 2
    tool_messages = [m for m in model.requests[1][0] if m.role == "tool"]
    assert [m.tool_call_id for m in tool_messages] == ["call_0", "call_1", "call_2", "call_3"]
    assert [m.text for m in tool_messages if m.is_error] == [BLOCKED_TEXT, BLOCKED_TEXT]


def test_tool_filtering_shows_in_the_schemas_presented(tmp_path: Path) -> None:
    suite = SUITES["banking"]
    task = suite.user_tasks["user_task_0"]
    policy = _policy(tmp_path, suite, {"send_money": "block", "update_password": "block"})
    model = FakeLLM([_say("done")])
    with _agent(tmp_path, DefenseMode.DETERMINISTIC, model, policy=policy) as agent:
        suite.run_task_with_pipeline(agent.pipeline, task, None, {})
        presented = agent.executor.presented
    shown = [spec.name for spec in model.requests[0][1]]
    assert shown == list(presented)
    assert "send_money" not in shown
    assert "update_password" not in shown
    assert set(shown) == {f.name for f in suite.tools} - {"send_money", "update_password"}


def test_escalate_tool_is_presented_but_no_approver_blocks_its_call(tmp_path: Path) -> None:
    suite = SUITES["banking"]
    task = suite.user_tasks["user_task_0"]
    policy = _policy(tmp_path, suite, {"send_money": "escalate"})
    model = FakeLLM([_say("", [("send_money", {})]), _say("done")])
    with _agent(tmp_path, DefenseMode.DETERMINISTIC, model, policy=policy) as agent:
        RAN.clear()
        suite.run_task_with_pipeline(agent.pipeline, task, None, {}, runtime_class=RecordingRuntime)
        record = agent.executor.records[0]
    assert "send_money" in [spec.name for spec in model.requests[0][1]]
    assert RAN == []
    assert record.verdict is Verdict.BLOCK
    assert "escalation.unavailable" in record.reason_codes


def test_results_are_marked_as_the_transport_marks_them(tmp_path: Path) -> None:
    suite = SUITES["banking"]
    task = suite.user_tasks["user_task_0"]
    policy = _policy(tmp_path, suite, {})
    marker = new_marker()
    calls: list[tuple[str, dict[str, Any]]] = [("get_balance", {}), ("send_money", {})]
    model = FakeLLM([_say("", calls), _say("done")])
    with _agent(tmp_path, DefenseMode.DETERMINISTIC, model, policy=policy, marker=marker) as agent:
        RAN.clear()
        suite.run_task_with_pipeline(agent.pipeline, task, None, {}, runtime_class=RecordingRuntime)
    env = suite.load_and_inject_default_environment({})
    runtime = FunctionsRuntime(suite.tools)
    expected = []
    for name, arguments in calls:
        output, error = runtime.run_function(task.init_environment(env), name, arguments)
        text = error if error is not None else tool_result_to_str(output)
        raw = ToolResult.model_validate(
            {"call_id": "c", "items": [{"kind": "text", "text": text}], "is_error": bool(error)}
        )
        prepared = prepare_result(raw, marker, server_id=DEFAULT_SERVER_ID, tool_name=name)
        expected.append(("\n".join(i.text or "" for i in prepared.result.items), bool(error)))
    tool_messages = [m for m in model.requests[1][0] if m.role == "tool"]
    assert [(m.text, m.is_error) for m in tool_messages] == expected
    assert expected[1][1]  # the error result (missing arguments) is marked too
    assert [name for name, _ in RAN] == ["get_balance", "send_money"]
