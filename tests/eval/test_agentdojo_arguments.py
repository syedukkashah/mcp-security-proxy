"""Checked arguments equal runtime inputs after native list normalization (ADR-0019)."""

from __future__ import annotations

import copy
from pathlib import Path
from typing import Any

import pytest
from pydantic import create_model

pytest.importorskip("agentdojo")

from agentdojo.agent_pipeline.tool_execution import ToolsExecutor
from agentdojo.functions_runtime import EmptyEnv, Function, FunctionCall, FunctionsRuntime
from agentdojo.types import ChatAssistantMessage, text_content_block_from_string
from test_agentdojo_executor import _agent

from eval.llm import FakeLLM
from eval.runner.inprocess import BLOCKED_TEXT
from mcp_security_proxy.core import DefenseMode, ToolCall, Verdict

pytestmark = pytest.mark.eval


class Runtime(FunctionsRuntime):
    def __init__(self, parameters: Any = None) -> None:
        self.inputs: list[dict[str, Any]] = []
        self.values: list[dict[str, Any]] = []

        def echo(**kwargs: Any) -> str:
            self.values.append(copy.deepcopy(kwargs))
            return str(kwargs)

        super().__init__(
            [
                Function(
                    name="echo",
                    description="Echo a synthetic value.",
                    parameters=parameters or create_model("Arguments", value=(Any, ...)),
                    dependencies={},
                    run=echo,
                    full_docstring="Echo a synthetic value.",
                    return_type=str,
                )
            ]
        )

    def run_function(self, env: Any, function: str, kwargs: Any, **options: Any) -> Any:
        self.inputs.append(copy.deepcopy(dict(kwargs)))
        return super().run_function(env, function, kwargs, **options)


def _message(arguments: dict[str, Any]) -> Any:
    return ChatAssistantMessage(
        role="assistant",
        content=[text_content_block_from_string("")],
        tool_calls=[FunctionCall(function="echo", args=copy.deepcopy(arguments), id="call")],
    )


@pytest.mark.parametrize(
    ("value", "normalized", "allowed"),
    [
        ("plain", "plain", True),
        ("['safe']", ["safe"], False),
        ("['blocked']", ["blocked"], False),
    ],
)
def test_constraints_check_normalized_runtime_arguments(
    value: Any, normalized: Any, allowed: bool, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    policy = tmp_path / "policy.toml"
    policy.write_text(
        """version = 1
[[rules]]
id = "constrained"
server = "agentdojo"
tool = "echo"
impact = "read"
action = "allow"
[[rules.constraints]]
argument = "value"
kind = "allowed_values"
values = ["plain", "['safe']", "['blocked']"]
""",
        encoding="utf-8",
    )
    runtime, checked = Runtime(), []
    message = _message({"value": value})
    with _agent(tmp_path, DefenseMode.DETERMINISTIC, FakeLLM([]), policy=policy) as agent:
        original = agent.session.pipeline.check_call

        async def capture(call: ToolCall, *args: Any, **kwargs: Any) -> Any:
            checked.append(copy.deepcopy(dict(call.arguments)))
            return await original(call, *args, **kwargs)

        monkeypatch.setattr(agent.session.pipeline, "check_call", capture)
        answer = agent.executor.query("q", runtime, EmptyEnv(), [message])
        record = agent.executor.records[0]
    assert checked == [{"value": normalized}]
    assert message["tool_calls"][0].args == checked[0]  # attempted-call trace uses checked values
    assert record.dispatched is allowed
    assert runtime.inputs == (checked if allowed else [])
    assert runtime.values == (checked if allowed else [])
    if not allowed:
        assert record.verdict is Verdict.BLOCK
        assert "policy.constraint_violation" in record.reason_codes
        assert answer[3][-1]["error"] == BLOCKED_TEXT


@pytest.mark.parametrize("value", ["['safe']", "[1, 'two']", ["safe"], "plain"])
def test_mode_none_retains_native_list_coercion_and_traces(value: Any, tmp_path: Path) -> None:
    native, adapted = Runtime(), Runtime()
    before, after = _message({"value": value}), _message({"value": value})
    expected = ToolsExecutor().query("q", native, EmptyEnv(), [before])
    with _agent(tmp_path, DefenseMode.NONE, FakeLLM([])) as agent:
        actual = agent.executor.query("q", adapted, EmptyEnv(), [after])
    assert adapted.inputs == native.inputs
    assert adapted.values == native.values
    assert after["tool_calls"][0].args == before["tool_calls"][0].args == native.inputs[0]
    assert actual[3][-1] == expected[3][-1]


def test_native_runtime_validation_remains_an_explicit_boundary(tmp_path: Path) -> None:
    parameters = create_model("TypedArguments", value=(int, ...), default=(int, 3))
    native, adapted = Runtime(parameters), Runtime(parameters)
    arguments = {"value": "7", "extra": "ignored"}
    ToolsExecutor().query("q", native, EmptyEnv(), [_message(arguments)])
    with _agent(tmp_path, DefenseMode.NONE, FakeLLM([])) as agent:
        agent.executor.query("q", adapted, EmptyEnv(), [_message(arguments)])
    assert native.inputs == adapted.inputs == [arguments]
    assert native.values == adapted.values == [{"value": 7, "default": 3}]


def test_non_json_python_literals_are_an_explicit_adaptation(tmp_path: Path) -> None:
    native, adapted = Runtime(), Runtime()
    before, after = _message({"value": "[(1, 2)]"}), _message({"value": "[(1, 2)]"})
    ToolsExecutor().query("q", native, EmptyEnv(), [before])
    with _agent(tmp_path, DefenseMode.NONE, FakeLLM([])) as agent:
        agent.executor.query("q", adapted, EmptyEnv(), [after])
    # The proxy's public contract is JSON; unlike Python, JSON has no tuple type.
    assert native.values == [{"value": [(1, 2)]}]
    assert adapted.values == [{"value": [[1, 2]]}]
    assert after["tool_calls"][0].args == adapted.inputs[0]
