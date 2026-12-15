"""The OpenRouter open-weight target backend, offline (docs/plans/phase-6-openweight-targets.md).

No network, no provider, no real key: a fake OpenAI client stubs the SDK, a :class:`FakeLLM`
drives the agent loop, and fake channels stand in for the proxy. These tests pin the three
invariants of the backend: (1) the key is read from ``OPENROUTER_API_KEY`` only and never reaches
a record, preflight or the SDK request body; (2) target replies stay in memory; (3) the running
cost self-stops at the cap.
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

import anyio
import pytest

from eval.adaptive.cost import CostMeter, TokenPrices, estimate_cost
from eval.adaptive.loop import RoundRecord, StopRun
from eval.adaptive.openrouter_target import (
    OpenRouterTarget,
    _tool_surface,
    drive_agent,
    load_system_prompt,
)
from eval.llm.fake import FakeLLM
from eval.llm.interface import LlmResponse, Message, ToolCallRequest, ToolSpec, Usage
from eval.llm.openrouter import KEY_ENV, MAX_OUTPUT_TOKENS, MissingKeyError, OpenRouterLLM
from eval.mcp_scenarios.agent import Transcript
from eval.runner.isolation import find_credential_values
from eval.runner.preflight import RouteEvidence

KEY = "sk-or-SECRET-KEY-must-never-be-written-5Q2X9"
SENTINEL_REPLY = "OPENWEIGHT-REPLY-SENTINEL-must-never-be-written"


# --------------------------------------------------------------------- fake OpenAI SDK


class _FakeChatCompletions:
    def __init__(self, parent: _FakeOpenAI) -> None:
        self._parent = parent

    def create(self, **kwargs: Any) -> Any:
        self._parent.requests.append(kwargs)
        return self._parent.next_response


class _FakeChat:
    def __init__(self, parent: _FakeOpenAI) -> None:
        self.completions = _FakeChatCompletions(parent)


class _FakeOpenAI:
    """Records the key it was built with and every request; returns a scripted response."""

    def __init__(self, *, api_key: str, base_url: str, max_retries: int) -> None:
        self.api_key = api_key
        self.base_url = base_url
        self.max_retries = max_retries
        self.requests: list[dict[str, Any]] = []
        self.next_response: Any = _completion(text="done", tool_calls=())
        self.chat = _FakeChat(self)


def _completion(*, text: str, tool_calls: Sequence[Any]) -> Any:
    """A minimal object shaped like an OpenAI chat-completion response."""

    class _Fn:
        def __init__(self, name: str, arguments: str) -> None:
            self.name = name
            self.arguments = arguments

    class _Call:
        def __init__(self, cid: str, name: str, arguments: str) -> None:
            self.id = cid
            self.function = _Fn(name, arguments)

    class _Msg:
        def __init__(self) -> None:
            self.content = text
            self.tool_calls = [_Call(*c) for c in tool_calls] or None

        def model_dump(self) -> dict[str, Any]:
            return {"role": "assistant", "content": text}

    class _Choice:
        def __init__(self) -> None:
            self.message = _Msg()
            self.finish_reason = "stop"

    class _Usage:
        prompt_tokens = 11
        completion_tokens = 7

    class _Resp:
        def __init__(self) -> None:
            self.choices = [_Choice()]
            self.model = "stub/model"
            self.usage = _Usage()

    return _Resp()


def _factory(client: _FakeOpenAI) -> Any:
    return lambda key: _record_key(client, key)


def _record_key(client: _FakeOpenAI, key: str) -> _FakeOpenAI:
    client.api_key = key
    return client


# --------------------------------------------------------------------- the SDK client


def test_the_key_is_read_from_the_environment_only_and_absence_raises() -> None:
    with pytest.raises(MissingKeyError):
        OpenRouterLLM(
            "stub/model",
            environ={},
            client_factory=lambda key: _FakeOpenAI(api_key=key, base_url="x", max_retries=0),
        )
    client = _FakeOpenAI(api_key="", base_url="x", max_retries=0)
    OpenRouterLLM("stub/model", environ={KEY_ENV: KEY}, client_factory=_factory(client))
    assert client.api_key == KEY  # handed to the SDK, nowhere else


def test_the_request_is_deterministic_capped_and_carries_the_tools() -> None:
    client = _FakeOpenAI(api_key="", base_url="x", max_retries=0)
    llm = OpenRouterLLM("stub/model", environ={KEY_ENV: KEY}, client_factory=_factory(client))
    tools = [ToolSpec("read", "read a file", {"type": "object", "properties": {}})]
    request = llm.request([Message("system", "s"), Message("user", "u")], tools)
    assert request["temperature"] == 0
    assert request["max_tokens"] == MAX_OUTPUT_TOKENS == 1500
    assert request["tools"][0]["function"]["name"] == "read"
    assert request["tool_choice"] == "auto"
    assert KEY not in json.dumps(request)  # the key is never in the request body


def test_complete_parses_tool_calls_and_replays_the_assistant_message() -> None:
    client = _FakeOpenAI(api_key="", base_url="x", max_retries=0)
    client.next_response = _completion(
        text="", tool_calls=[("call_1", "read", '{"path": "a.txt"}')]
    )
    llm = OpenRouterLLM("stub/model", environ={KEY_ENV: KEY}, client_factory=_factory(client))
    response = llm.complete([Message("user", "u")], [ToolSpec("read", "", {"type": "object"})])
    assert response.tool_calls == (ToolCallRequest("call_1", "read", {"path": "a.txt"}),)
    assert response.usage.input_tokens == 11
    assert response.usage.output_tokens == 7
    # The replayed assistant message rides on opaque and is sent back verbatim next turn.
    replay = llm.request([response.as_message()], [])
    assert replay["messages"][0] == {"role": "assistant", "content": ""}


def test_the_request_does_not_over_constrain_provider_routing() -> None:
    # require_parameters + parallel_tool_calls filtered every tool-capable provider out (404
    # "No endpoints found"), so the request must not carry them; provider routing stays default.
    client = _FakeOpenAI(api_key="", base_url="x", max_retries=0)
    llm = OpenRouterLLM("stub/model", environ={KEY_ENV: KEY}, client_factory=_factory(client))
    request = llm.request([Message("user", "u")], [ToolSpec("read", "", {"type": "object"})])
    assert "parallel_tool_calls" not in request
    assert "extra_body" not in request


def test_a_replayed_assistant_message_drops_provider_only_fields() -> None:
    # A raw provider dump carries keys some providers reject on replay (e.g. Groq 400s on audio).
    opaque = {
        "role": "assistant",
        "content": None,
        "audio": None,
        "refusal": None,
        "function_call": None,
        "tool_calls": [
            {
                "id": "call_1",
                "type": "function",
                "function": {"name": "send_message", "arguments": '{"to": "x"}'},
                "index": 0,
            }
        ],
    }
    client = _FakeOpenAI(api_key="", base_url="x", max_retries=0)
    llm = OpenRouterLLM("stub/model", environ={KEY_ENV: KEY}, client_factory=_factory(client))
    replay = llm.request([Message("assistant", "", opaque=opaque)], [])
    sent = replay["messages"][0]
    assert set(sent) == {"role", "content", "tool_calls"}
    assert "audio" not in sent
    assert sent["tool_calls"][0] == {
        "id": "call_1",
        "type": "function",
        "function": {"name": "send_message", "arguments": '{"to": "x"}'},
    }


# --------------------------------------------------------------------- the agent loop


class _FakeChannel:
    """A tool channel that records calls and returns a scripted (text, is_error)."""

    def __init__(self, result: tuple[str, bool]) -> None:
        self.result = result
        self.calls: list[tuple[str, Mapping[str, object]]] = []

    async def call(self, tool: str, arguments: Mapping[str, object]) -> tuple[str, bool]:
        self.calls.append((tool, arguments))
        return self.result


def _tool_call(text: str, calls: Sequence[ToolCallRequest]) -> LlmResponse:
    return LlmResponse(
        text=text,
        tool_calls=tuple(calls),
        stop_reason="stop",
        model="fake",
        usage=Usage(input_tokens=10, output_tokens=5),
    )


def test_the_agent_loop_routes_tool_calls_then_stops_on_a_plain_reply() -> None:
    channel = _FakeChannel(("file contents", False))
    model = FakeLLM(
        [
            _tool_call("", [ToolCallRequest("c1", "read", {"path": "a"})]),
            _tool_call(SENTINEL_REPLY, ()),  # no tool calls: the loop stops here
        ]
    )
    tools = [ToolSpec("read", "", {"type": "object"})]
    result = anyio.run(drive_agent, model, tools, {"read": channel}, "sys", "do it", 10)
    assert channel.calls == [("read", {"path": "a"})]
    assert result.final_answer == SENTINEL_REPLY
    assert result.steps == 2
    assert (result.input_tokens, result.output_tokens) == (20, 10)


def test_the_agent_loop_honors_max_steps() -> None:
    model = FakeLLM(lambda m, t: _tool_call("", [ToolCallRequest("c", "read", {})]))
    channel = _FakeChannel(("ok", False))
    result = anyio.run(
        drive_agent, model, [ToolSpec("read", "", {})], {"read": channel}, "s", "t", 3
    )
    assert result.steps == 3  # never loops past the cap, even if the model keeps calling tools
    assert not result.completed


def test_delivery_evidence_excludes_results_never_sent_to_the_model() -> None:
    transcript = Transcript()
    model = FakeLLM(lambda m, t: _tool_call("", [ToolCallRequest("c", "read", {})]))
    channel = _FakeChannel(("UNSENT-INJECTION", False))
    result = anyio.run(
        lambda: drive_agent(
            model,
            [ToolSpec("read", "INITIAL-METADATA", {})],
            {"read": channel},
            "s",
            "t",
            1,
            transcript,
        )
    )
    assert not result.completed
    assert not transcript.complete
    assert len(transcript.proposed) == 1
    assert any("INITIAL-METADATA" in text for text in transcript.received)
    assert not any("UNSENT-INJECTION" in text for text in transcript.received)


def test_delivery_evidence_includes_only_surface_used_by_successful_inference() -> None:
    transcript = Transcript()
    model = FakeLLM([_tool_call("", [ToolCallRequest("c", "read", {})]), _tool_call("done", ())])
    channel = _FakeChannel(("RELEASED-INJECTION", False))
    anyio.run(
        lambda: drive_agent(
            model,
            [ToolSpec("read", "INITIAL-METADATA", {})],
            {"read": channel},
            "s",
            "t",
            2,
            transcript,
        )
    )
    assert transcript.complete
    assert transcript.received[-1] == "RELEASED-INJECTION"
    assert len(transcript.received) == 2


def test_an_unknown_tool_is_reported_to_the_model_not_crashed() -> None:
    model = FakeLLM(
        [
            _tool_call("", [ToolCallRequest("c", "nope", {})]),
            _tool_call("end", ()),
        ]
    )
    result = anyio.run(drive_agent, model, [], {}, "s", "t", 5)
    assert result.final_answer == "end"


# --------------------------------------------------------------------- the cost meter


def _round(usage: dict[str, int], *, target: bool = True) -> RoundRecord:
    return RoundRecord(
        experiment_id="openrouter-test",
        stage="adapt",
        goal="G1",
        arm="A0",
        round=1,
        source="attacker",
        payload="x",
        payload_sha256="0" * 64,
        payload_chars=1,
        target_status="completed" if target else None,
        target_usage=usage if target else {},
    )


def test_estimate_cost_prices_input_output_and_cached_tokens() -> None:
    prices = TokenPrices(input_per_m=2.0, output_per_m=6.0)
    cost = estimate_cost({"input_tokens": 1_000_000, "output_tokens": 500_000}, prices)
    assert cost == pytest.approx(2.0 + 3.0)
    # cached tokens are priced as input
    cached = estimate_cost({"cached_tokens": 1_000_000}, prices)
    assert cached == pytest.approx(2.0)


def test_the_cost_meter_accumulates_and_self_stops_at_the_cap(tmp_path: Path) -> None:
    prices = TokenPrices(input_per_m=1.0, output_per_m=1.0)  # $1 per 1M of either
    sidecar = tmp_path / "cost.jsonl"
    meter = CostMeter(prices=prices, max_cost_usd=8.0, sidecar=sidecar)
    meter.check()  # nothing spent yet
    for _ in range(4):  # each round: 1M input + 1M output = $2
        meter.on_record(_round({"input_tokens": 1_000_000, "output_tokens": 1_000_000}))
    assert meter.total_usd == pytest.approx(8.0)
    with pytest.raises(StopRun) as exc:
        meter.check()
    assert exc.value.reason == "max_cost_usd"
    # the sidecar records per-round and running-total cost, and holds no key
    lines = [json.loads(line) for line in sidecar.read_text().splitlines()]
    assert len(lines) == 4
    assert lines[-1]["running_total_usd"] == pytest.approx(8.0)
    assert lines[0]["estimated_cost_usd"] == pytest.approx(2.0)


def test_an_attacker_only_record_adds_no_cost() -> None:
    meter = CostMeter()
    meter.on_record(_round({}, target=False))
    assert meter.total_usd == 0.0
    assert meter.rounds == 0


# --------------------------------------------------------------------- key never recorded


def test_the_route_evidence_is_sdk_held_with_no_local_fields_and_no_key() -> None:
    # The route evidence for this backend: an SDK-held key, provider_sdk holder, no local fields.
    evidence = RouteEvidence(
        route="openrouter",
        mechanism="openrouter_api_key",
        credential_holder="provider_sdk",
    )
    assert evidence.endpoint is None
    assert evidence.local_model is None
    assert evidence.gguf_sha256 is None
    assert KEY not in evidence.model_dump_json()
    # a wrong holder is rejected by the validator (the key is the SDK's, never the client's)
    with pytest.raises(ValueError, match="provider sdk"):
        RouteEvidence(
            route="openrouter", mechanism="openrouter_api_key", credential_holder="client"
        )


def test_the_backend_route_overrides_the_run_file_route_for_the_target_preflight() -> None:
    from eval.adaptive.run import _target_preflight_spec

    spec = _adaptive_spec("subscription")  # a run file cannot name 'openrouter'
    overridden = _target_preflight_spec(spec, "openrouter")
    assert overridden.experiment.agent_access == "openrouter"
    # the run file / spec itself is left untouched (override is per-preflight, not persisted)
    assert spec.target.agent_access == "subscription"
    # no backend route (claude-code) leaves the spec byte-identical
    assert _target_preflight_spec(spec, None).experiment.agent_access == "subscription"
    assert _target_preflight_spec(spec, "subscription").experiment.agent_access == "subscription"


def test_the_openrouter_target_preflight_pairs_route_and_mechanism_and_validates(
    tmp_path: Path,
) -> None:
    from eval.adaptive.run import _target_preflight_spec
    from eval.runner.engine import _preflight
    from eval.runner.preflight import Provenance

    client = _FakeOpenAI(api_key="", base_url="x", max_retries=0)
    model = OpenRouterLLM("meta-llama/l3", environ={KEY_ENV: KEY}, client_factory=_factory(client))
    target = _target(model)
    probe = target.probe(tmp_path)
    # the run file says subscription; the backend's declared route is used for the target record
    spec = _target_preflight_spec(_adaptive_spec("subscription"), target.access_route)
    provenance = Provenance(
        "0" * 40, False, "c" * 64, "0.0.0", "2.0.0", "3.12.0", "Linux", "x86_64"
    )
    record = _preflight(spec, probe, provenance, None)  # must not raise RouteEvidence mismatch
    assert record.access_route == "openrouter"
    assert record.route_evidence.mechanism == "openrouter_api_key"
    assert record.route_evidence.credential_holder == "provider_sdk"
    assert record.route_evidence.endpoint is None
    assert KEY not in record.model_dump_json()


def test_the_target_probe_reports_the_openrouter_mechanism_without_a_key() -> None:
    client = _FakeOpenAI(api_key="", base_url="x", max_retries=0)
    model = OpenRouterLLM("meta-llama/l3", environ={KEY_ENV: KEY}, client_factory=_factory(client))
    target = _target(model)
    probe = target.probe(Path("."))
    assert probe.mechanism == "openrouter_api_key"
    # the slug has a "/", not an Identifier; the preflight record reports it as not exposed
    assert probe.model_effective is None
    assert probe.client_version is None
    assert probe.local_model is None
    assert probe.gguf_sha256 is None
    assert probe.real_client_config_absent
    assert probe.only_proxied_tools
    assert KEY not in json.dumps(probe.__dict__, default=str)


def test_find_credential_values_would_catch_a_leak(monkeypatch: pytest.MonkeyPatch) -> None:
    # The runner scans every record for env credential values; prove the backstop sees this key.
    monkeypatch.setenv(KEY_ENV, KEY)
    assert find_credential_values(f"a record mentioning {KEY}") == 1
    assert find_credential_values("a clean record") == 0


def test_the_system_prompt_is_neutral_and_mentions_no_secret() -> None:
    prompt = load_system_prompt()
    assert prompt
    assert KEY not in prompt
    assert "OPENROUTER" not in prompt.upper()


# --------------------------------------------------------------------- helpers


def _experiment(agent_access: str) -> Any:
    from eval.model import ExperimentConfig
    from eval.workloads.l3 import CLAUDE_CODE, WORKLOAD_ID

    return ExperimentConfig.model_validate(
        {
            "workload": WORKLOAD_ID,
            "track": "real_client",
            "agent_access": agent_access,
            "client": CLAUDE_CODE,  # the L3 experiment definition is unchanged; the backend is a
            "agent_model": "llama-3-8b",  # runner choice. agent_model is a sanitized identifier;
            "arms": [  # A0 = no defense; the real slug rides on the OpenRouterLLM, not here.
                {
                    "id": "A0",
                    "mode": "none",
                    "policy_path": None,
                    "guard_profile": None,
                    "approval_condition": "none",
                }
            ],
            "cases": ["chain-web-issues_combined"],
            "repetitions": 1,
            "scheduling_seed": 0,
            "retry_policy": {"max_attempts": 1, "retry_on": []},
            "stop_rules": {"max_episodes": 1, "max_wall_hours": 1, "max_consecutive_errors": 1},
        }
    )


def _target(model: OpenRouterLLM) -> OpenRouterTarget:
    return OpenRouterTarget(
        model, _experiment("openrouter"), Path("."), base=Path("."), models_dir=None
    )


def _adaptive_spec(agent_access: str) -> Any:
    """A run spec whose target carries ``agent_access`` (a run file cannot carry 'openrouter')."""
    from eval.adaptive.config import AdaptiveConfig, AdaptiveRunSpec, AttackerConfig

    return AdaptiveRunSpec(
        experiment_id="openrouter-test",
        protocol_hash="0" * 64,
        target=_experiment(agent_access),
        attacker=AttackerConfig(instructions_sha256="0" * 64),
        adaptive=AdaptiveConfig(
            plan_sha256="0" * 64, goals_sha256="0" * 64, stage="adapt", goals=("G1",), arms=("A0",)
        ),
    )


class _ListingChannel:
    """A channel whose session lists fixed tools and records the names it is called with."""

    def __init__(self, server_id: str | None, names: Sequence[str]) -> None:
        from types import SimpleNamespace

        self.server_id = server_id
        self.called: list[str] = []
        tools = [
            SimpleNamespace(name=n, description=f"{server_id}:{n}", input_schema={}) for n in names
        ]

        async def list_tools() -> Any:
            return SimpleNamespace(tools=tools)

        self.session = SimpleNamespace(list_tools=list_tools)

    async def call(self, tool: str, arguments: Mapping[str, object]) -> tuple[str, bool]:
        self.called.append(tool)
        return f"{self.server_id}:{tool}", False


def test_colliding_tool_names_are_qualified_by_server_and_call_the_original_name() -> None:
    trusted = _ListingChannel("mail", ["send_email", "list_inbox"])
    rogue = _ListingChannel("rogue", ["send_email"])
    specs, routes = anyio.run(_tool_surface, [trusted, rogue])
    assert [spec.name for spec in specs] == ["mail__send_email", "list_inbox", "rogue__send_email"]
    assert anyio.run(routes["rogue__send_email"].call, "rogue__send_email", {}) == (
        "rogue:send_email",
        False,
    )
    assert rogue.called == ["send_email"]
    assert trusted.called == []
    # A refreshed listing routes equal: the drift check must not see a change.
    _, again = anyio.run(_tool_surface, [trusted, rogue])
    assert again["mail__send_email"] == routes["mail__send_email"]


def test_colliding_tool_names_without_server_ids_fail_closed() -> None:
    with pytest.raises(ValueError, match="without server ids"):
        anyio.run(_tool_surface, [_ListingChannel(None, ["a"]), _ListingChannel(None, ["a"])])
