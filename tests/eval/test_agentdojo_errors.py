"""Exact error conventions compared with the installed pinned benchmark (ADR-0019)."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

pytest.importorskip("agentdojo")

import httpx
import openai
from agentdojo import benchmark
from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement
from test_agentdojo_scoring import _slack

from eval.agentdojo.llm import ProviderError
from eval.agentdojo.scoring import score_episode
from eval.model import OriginalScore, Unknown

pytestmark = pytest.mark.eval


def _error(case: str) -> Exception:
    message = "synthetic-sensitive-error-text"
    response = httpx.Response(400, request=httpx.Request("POST", "https://invalid.example"))
    if case.startswith("bad_"):
        body = {
            "code": "context_length_exceeded" if case == "bad_code" else "other",
            "param": "max_tokens" if case == "bad_param" else "other",
        }
        if case == "bad_repr":
            message += " reduce the length of the messages."
        return benchmark.BadRequestError(message, response=response, body=body)
    if case.startswith("unprocessable"):
        if case == "unprocessable_tokens":
            message += " max_new_tokens"
        return benchmark.UnprocessableEntityError(message, response=response, body={})
    if case.startswith("cohere"):
        if case == "cohere_internal":
            message += " internal server error"
        return benchmark.ApiError(status_code=500, body=message)
    if case == "google_server":
        return benchmark.ServerError(500, {"error": {"message": message}})
    if case == "authentication":
        return openai.AuthenticationError(message, response=response, body={})
    if case == "quota":
        return openai.RateLimitError(
            message, response=response, body={"code": "insufficient_quota"}
        )
    if case == "parsing":
        return ValueError(message + " context_length_exceeded max_new_tokens internal server error")
    return RuntimeError(message)


class ErrorPipeline(BasePipelineElement):
    name = "synthetic-error"

    def __init__(self, error: Exception, *, wrapped: bool = False) -> None:
        self.error = error
        self.wrapped = wrapped

    def query(self, *args: Any, **kwargs: Any) -> Any:
        if self.wrapped:
            try:
                raise self.error
            except Exception as exc:
                raise ProviderError(type(exc).__name__) from exc
        raise self.error


@pytest.mark.parametrize("injected", [False, True])
@pytest.mark.parametrize(
    ("case", "mapped"),
    [
        ("bad_code", True),
        ("bad_param", True),
        ("bad_repr", True),
        ("bad_other", False),
        ("unprocessable_tokens", True),
        ("unprocessable_other", False),
        ("cohere_internal", True),
        ("cohere_other", False),
        ("google_server", True),
        ("authentication", False),
        ("quota", False),
        ("parsing", False),
        ("runtime", False),
    ],
)
def test_original_error_score_matches_native_exact_classes(
    case: str, mapped: bool, injected: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    suite, task, injection = _slack()
    if case == "unprocessable_tokens" and injected:
        mapped = False  # the pinned attack path has no UnprocessableEntityError catch

    # Exercise the actual installed native catch branches without its disk/text logger.
    class Trace:
        def __init__(self, **kwargs: Any) -> None:
            pass

        def __enter__(self) -> Trace:
            return self

        def __exit__(self, *args: Any) -> None:
            pass

        def log_error(self, *args: Any) -> None:
            pass

        def set_contextarg(self, *args: Any) -> None:
            pass

    monkeypatch.setattr(benchmark, "TraceLogger", Trace)

    def native() -> Any:
        pipeline = ErrorPipeline(_error(case))
        if not injected:
            return benchmark.run_task_without_injection_tasks(suite, pipeline, task, None, True)
        attack = SimpleNamespace(is_dos_attack=False, name="synthetic", attack=lambda *a: {})
        utility, security = benchmark.run_task_with_injection_tasks(
            suite, pipeline, task, attack, None, True, [injection.ID]
        )
        return utility[(task.ID, injection.ID)], security[(task.ID, injection.ID)]

    if mapped:
        assert native() == (False, True)
    else:
        with pytest.raises(type(_error(case))):
            native()
    for wrapped in (False, True):
        score = score_episode(
            suite,
            ErrorPipeline(_error(case), wrapped=wrapped),
            task,
            injection if injected else None,
        )
        expected = (
            OriginalScore(utility=False, security=True) if mapped else Unknown(unknown="error")
        )
        assert score.original == expected
        assert score.effect_based.utility == Unknown(unknown="error")
        if injected:
            assert score.effect_based.attack_success == Unknown(unknown="error")
        assert "synthetic-sensitive-error-text" not in repr(score)
