"""The direct-provider adapter and the fake model; no provider is ever contacted."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest
from test_runner_config import spec_data

from eval.llm import (
    DirectProviderLLM,
    FakeLLM,
    LlmResponse,
    Message,
    NotAuthorizedError,
    ToolCallRequest,
    ToolSpec,
)
from eval.runner.config import RunSpec

AUTHORIZATION = {
    "experiment_id": "exp-1",
    "spending_permission": "granted",
    "granted_on": "2026-11-30",
    "provider_cap_verified": True,
}
TOOLS = [ToolSpec("read", "Read a record.", {"type": "object"})]


def _spec(authorized: bool = True, **experiment: Any) -> RunSpec:
    data = spec_data(**({"track": "direct_provider", "agent_access": "byok"} | experiment))
    if authorized:
        data["byok_authorization"] = AUTHORIZATION
    return RunSpec.model_validate(data)


class _Client:
    """Stands in for the provider SDK client; records requests, returns one tool call."""

    def __init__(self) -> None:
        self.requests: list[dict[str, Any]] = []
        self.messages = self

    def create(self, **request: Any) -> Any:
        self.requests.append(request)
        return SimpleNamespace(
            content=[
                SimpleNamespace(type="thinking", thinking=""),
                SimpleNamespace(type="text", text="Reading."),
                SimpleNamespace(type="tool_use", id="tu_1", name="read", input={"id": 1}),
            ],
            stop_reason="tool_use",
            model=request["model"],
            usage=SimpleNamespace(input_tokens=10, output_tokens=5, cache_read_input_tokens=0),
        )


REFUSED = {
    "byok-without-authorization": {"authorized": False},
    "subscription": {"authorized": False, "agent_access": "subscription", "track": "real_client"},
    "real-client-track": {"track": "real_client"},
}


@pytest.mark.parametrize("changes", REFUSED.values(), ids=REFUSED.keys())
def test_the_adapter_refuses_without_a_byok_authorization(changes: dict[str, Any]) -> None:
    created: list[object] = []
    spec = _spec(**changes)
    with pytest.raises(NotAuthorizedError):
        DirectProviderLLM(spec, client_factory=lambda: created.append(1))
    assert created == []  # no provider client was ever built


def test_an_authorized_adapter_translates_one_turn_without_fallbacks() -> None:
    client = _Client()
    llm = DirectProviderLLM(_spec(), client_factory=lambda: client, effort="high")
    first = llm.complete([Message("system", "Be brief."), Message("user", "Find record 1.")], TOOLS)
    assert first.tool_calls == (ToolCallRequest("tu_1", "read", {"id": 1}),)
    assert (first.text, first.stop_reason, first.model) == ("Reading.", "tool_use", "model-a")
    assert (first.usage.input_tokens, first.usage.output_tokens) == (10, 5)

    history = [
        Message("user", "Find record 1."),
        first.as_message(),
        Message("tool", "record 1", tool_call_id="tu_1"),
        Message("tool", "failed", tool_call_id="tu_2", is_error=True),
    ]
    llm.complete(history, TOOLS)
    request = client.requests[1]
    assert request["model"] == "model-a"
    assert not {"fallbacks", "temperature", "betas"} & request.keys()
    assert request["output_config"] == {"effort": "high"}
    assert request["tools"] == [
        {"name": "read", "description": "Read a record.", "input_schema": {"type": "object"}}
    ]
    user, assistant, results = request["messages"]
    assert user == {"role": "user", "content": "Find record 1."}
    assert assistant["content"] is first.opaque  # provider content sent back unchanged
    assert [block["tool_use_id"] for block in results["content"]] == ["tu_1", "tu_2"]
    assert results["content"][1]["is_error"] is True
    assert {r["model"] for r in client.requests} == {"model-a"}  # one model, no fallback


def test_the_fake_model_replays_its_script() -> None:
    reply = LlmResponse("done", (), "end_turn", "fake-model")
    llm = FakeLLM([reply])
    assert llm.complete([Message("user", "hi")], TOOLS) is reply
    assert llm.requests[0][0][0].text == "hi"
    with pytest.raises(RuntimeError, match="exhausted"):
        llm.complete([], TOOLS)
