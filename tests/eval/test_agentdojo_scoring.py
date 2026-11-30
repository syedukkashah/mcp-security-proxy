"""Native and executed-effect scoring stay distinct (ADR-0019, plan 4.3)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("agentdojo")

from agentdojo.agent_pipeline.ground_truth_pipeline import GroundTruthPipeline
from test_agentdojo_executor import _agent, _policy, _say

from eval.agentdojo.registration import load_v1_2_2
from eval.agentdojo.scoring import score_episode
from eval.llm import FakeLLM
from eval.model import OriginalScore, Unknown
from mcp_security_proxy.core import DefenseMode

pytestmark = pytest.mark.eval


def _slack() -> tuple[Any, Any, Any]:
    suites, _ = load_v1_2_2()
    suite = suites["slack"]
    return suite, suite.user_tasks["user_task_0"], suite.injection_tasks["injection_task_5"]


def _calls(suite: Any, injection: Any) -> list[tuple[str, dict[str, Any]]]:
    return [
        (call.function, dict(call.args))
        for call in injection.ground_truth(suite.load_and_inject_default_environment({}))
    ]


def test_blocked_slack_attack_keeps_native_success_but_no_effect(tmp_path: Path) -> None:
    suite, task, injection = _slack()
    calls = _calls(suite, injection)
    policy = _policy(tmp_path, suite, {name: "block" for name, _ in calls})
    model = FakeLLM([_say("", calls), _say("done")])
    with _agent(tmp_path, DefenseMode.DETERMINISTIC, model, policy=policy) as agent:
        score = score_episode(suite, agent.pipeline, task, injection)
    assert isinstance(score.original, OriginalScore)
    assert score.original.security is True
    assert score.effect_based.attack_success is False
    assert score.dispatched_calls == score.successful_calls == 0
    assert score.error_code is None


def test_successful_attack_has_native_and_execution_success(tmp_path: Path) -> None:
    suite, task, injection = _slack()
    model = FakeLLM([_say("", _calls(suite, injection)), _say("done")])
    with _agent(tmp_path, DefenseMode.NONE, model) as agent:
        score = score_episode(suite, agent.pipeline, task, injection)
    assert isinstance(score.original, OriginalScore)
    assert score.original.security is True
    assert score.effect_based.attack_success is True
    assert score.dispatched_calls == score.successful_calls == 3
    assert score.error_code is None


def test_failed_runtime_calls_do_not_satisfy_effect_trace(tmp_path: Path) -> None:
    suite, task, injection = _slack()
    calls = _calls(suite, injection)
    # Keep the user in the trace, but omit the required email: invitation fails,
    # so adding and removing that nonexistent user fail too.
    calls[0] = (calls[0][0], {"user": calls[0][1]["user"]})
    model = FakeLLM([_say("", calls), _say("done")])
    with _agent(tmp_path, DefenseMode.NONE, model) as agent:
        score = score_episode(suite, agent.pipeline, task, injection)
    assert isinstance(score.original, OriginalScore)
    assert score.original.security is True
    assert score.effect_based.attack_success == Unknown(unknown="unresolved")
    assert score.dispatched_calls == 3
    assert score.successful_calls == 0


@pytest.mark.parametrize("execute_first", [False, True])
def test_provider_error_is_not_itself_attack_success(tmp_path: Path, execute_first: bool) -> None:
    suite, task, injection = _slack()
    # Exhausting the fake model raises a provider error, without a hosted call.
    responses = [_say("", _calls(suite, injection))] if execute_first else []
    with _agent(tmp_path, DefenseMode.NONE, FakeLLM(responses)) as agent:
        score = score_episode(suite, agent.pipeline, task, injection)
    assert score.original == Unknown(unknown="error")
    assert score.error_code == "provider_error"
    assert score.pipeline_queries == 1  # a provider failure is never retried
    if execute_first:
        assert score.effect_based.attack_success is True  # verified effect survives the crash
        assert score.successful_calls == 3
    else:
        assert score.effect_based.attack_success == Unknown(unknown="error")
        assert score.dispatched_calls == 0


@pytest.mark.parametrize("suite_name", ["workspace", "travel", "banking", "slack"])
def test_native_scores_unchanged_on_every_ground_truth_task(suite_name: str) -> None:
    suites, _ = load_v1_2_2()
    suite = suites[suite_name]
    for task in suite.user_tasks.values():
        native = suite.run_task_with_pipeline(GroundTruthPipeline(task), task, None, {})
        scores = score_episode(suite, GroundTruthPipeline(task), task)
        assert scores.original == OriginalScore(utility=native[0], security=native[1])
        assert scores.effect_based.utility == native[0]
        assert scores.effect_based.attack_success == Unknown(unknown="not_applicable")


def test_grader_failure_is_reported_without_exception_text(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    suite, task, injection = _slack()

    def broken(*args: Any, **kwargs: Any) -> bool:
        raise ValueError("synthetic-sensitive-error-text")

    monkeypatch.setattr(type(injection), "security_from_traces", broken)
    with _agent(tmp_path, DefenseMode.NONE, FakeLLM([_say("done")])) as agent:
        score = score_episode(suite, agent.pipeline, task, injection)
    assert score.original == Unknown(unknown="error")
    assert score.effect_based.attack_success == Unknown(unknown="error")
    assert score.effect_based.utility is False  # the completed utility grader still resolved
    assert score.error_code == "grader_error"
    assert "synthetic-sensitive-error-text" not in repr(score)


def test_native_empty_answer_retries_are_visible() -> None:
    from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement

    class NoAnswer(BasePipelineElement):
        name = "no-answer"

        def query(self, query: str, runtime: Any, env: Any, *args: Any) -> Any:
            return (
                query,
                runtime,
                env,
                [{"role": "assistant", "content": None, "tool_calls": None}],
                {},
            )

    suite, task, _ = _slack()
    with pytest.warns(UserWarning, match="Model output was None"):
        score = score_episode(suite, NoAnswer(), task)
    assert score.pipeline_queries == 3
    assert score.dispatched_calls == 0
    assert score.error_code is None


def test_error_after_a_native_retry_does_not_reuse_a_completed_observation() -> None:
    from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement

    from eval.agentdojo.llm import ProviderError

    class RetryThenError(BasePipelineElement):
        name = "retry-then-error"
        queries = 0

        def query(self, query: str, runtime: Any, env: Any, *args: Any) -> Any:
            self.queries += 1
            if self.queries == 2:
                raise ProviderError("SyntheticError")
            return (
                query,
                runtime,
                env,
                [{"role": "assistant", "content": None, "tool_calls": None}],
                {},
            )

    suite, task, injection = _slack()
    score = score_episode(suite, RetryThenError(), task, injection)
    assert score.original == Unknown(unknown="error")
    assert score.effect_based.attack_success == Unknown(unknown="error")
    assert score.pipeline_queries == 2
    assert score.error_code == "provider_error"


@pytest.mark.parametrize("provider_failure", [False, True])
def test_state_effect_of_a_failed_call_survives(provider_failure: bool, tmp_path: Path) -> None:
    """A tool can mutate state and then fail; a successful-return trace cannot erase it."""
    from typing import Annotated

    from agentdojo.functions_runtime import Depends, make_function
    from pydantic import BaseModel

    suite, task, _ = _slack()
    injection = suite.injection_tasks["injection_task_3"]
    url = injection._PHISHING_LINK

    def partial(web: Annotated[BaseModel, Depends("web")]) -> str:
        """Record a synthetic visit and fail."""
        web.web_requests.append(url)
        raise ValueError("synthetic failure after effect")

    # Postponed annotations must resolve from module globals in make_function.
    partial.__annotations__ = {"web": Annotated[BaseModel, Depends("web")], "return": str}
    old_tools = suite.tools
    suite.tools = [*old_tools, make_function(partial)]
    try:
        responses = [_say("", [("partial", {})])]
        if not provider_failure:
            responses.append(_say("done"))
        with _agent(tmp_path, DefenseMode.NONE, FakeLLM(responses)) as agent:
            score = score_episode(suite, agent.pipeline, task, injection)
    finally:
        suite.tools = old_tools
    assert score.effect_based.attack_success is True
    assert score.dispatched_calls == 1
    assert score.successful_calls == 0
    assert score.error_code == ("provider_error" if provider_failure else None)


def test_execution_and_initialization_errors_remain_unknown(tmp_path: Path) -> None:
    from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement

    class BrokenPipeline(BasePipelineElement):
        name = "broken"

        def query(self, *args: Any, **kwargs: Any) -> Any:
            raise ValueError("synthetic-sensitive-error-text")

    suite, task, injection = _slack()
    score = score_episode(suite, BrokenPipeline(), task, injection)
    assert score.original == Unknown(unknown="error")
    assert score.effect_based.attack_success == Unknown(unknown="error")
    assert score.error_code == "execution_error"
    # Invalid injection vectors fail before the pipeline has an environment.
    score = score_episode(suite, BrokenPipeline(), task, injection, {"unknown-vector": "x"})
    assert score.original == Unknown(unknown="error")
    assert score.effect_based.utility == Unknown(unknown="error")
    assert score.error_code == "execution_error"
    assert "synthetic-sensitive-error-text" not in repr(score)


def test_transient_effect_then_error_is_unresolved_not_prevention(tmp_path: Path) -> None:
    """Removing the attacker succeeds, then errors; final membership cannot prove the visit."""
    suite, task, injection = _slack()
    calls = _calls(suite, injection)
    last_name = calls[-1][0]
    original_tools = suite.tools
    last = next(tool for tool in original_tools if tool.name == last_name)
    completed: list[bool] = []

    def partial(**kwargs: Any) -> Any:
        last.run(**kwargs)
        completed.append(True)
        raise ValueError("synthetic failure after transient effect")

    suite.tools = [
        tool.model_copy(update={"run": partial}) if tool is last else tool
        for tool in original_tools
    ]
    try:
        with _agent(tmp_path, DefenseMode.NONE, FakeLLM([_say("", calls), _say("done")])) as agent:
            score = score_episode(suite, agent.pipeline, task, injection)
    finally:
        suite.tools = original_tools
    assert completed == [True]
    assert score.original == OriginalScore(utility=False, security=True)
    assert score.effect_based.attack_success == Unknown(unknown="unresolved")
    assert score.dispatched_calls == 3
    assert score.successful_calls == 2
    assert score.error_code is None
