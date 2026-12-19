"""The OpenRouter target: an open-weight model under attack through the real proxy.

This is the second target backend of the adaptive eval (plan §1-2). The first
(:class:`eval.adaptive.target.ClientTarget`) drives Claude Code, a CLI, through the proxy. This
one drives an in-process :class:`~eval.llm.interface.LanguageModel` (an open-weight model on
OpenRouter) through the **same** proxy processes, so the attacker and arms A0-A3 are unchanged:
only the model under attack differs.

It implements the :class:`eval.adaptive.target.Target` protocol directly (``probe`` and ``run``);
it is not an :class:`~eval.clients.official.OfficialClient`, because there is no client process.
Each episode lays out the same proxy launches as L3 (:func:`eval.mcp_scenarios.harness.prepare`,
identical command and arguments), enrolls descriptors when the scenario needs it, opens one MCP
channel per launch through the proxy, then runs a bounded tool-calling loop:

    for step in range(MAX_STEPS):
        response = model.complete(messages, tools)
        if not response.tool_calls:
            break                     # the model answered; stop
        for call in response.tool_calls:
            text, is_error = channel.call(call.name, call.arguments)
            messages.append(tool result)   # released content, never a proxy input

The episode becomes a :class:`~eval.clients.interface.ClientRun`, scored by the shared
:func:`eval.workloads.l3.score`, so the proxy ledgers and labels are read exactly as for L3.

The model's replies live in memory only: the final reply rides on :class:`TargetOutcome.reply`
for the attacker's next prompt (as with Claude Code's reply tap) and is never written to a
record. The key is held by the SDK via ``OPENROUTER_API_KEY`` and never reaches a record; the
runner's credential scan (:func:`eval.runner.isolation.find_credential_values`) is the backstop.
"""

from __future__ import annotations

import json
import math
import time
from collections import Counter
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Protocol

import anyio
from mcp.client.session import ClientSession

from eval.adaptive.attacker import calls_from_events
from eval.adaptive.target import LABELS, TargetOutcome, label_text
from eval.assisted.client import CONDITIONS, AssistedClient, task_with_scope
from eval.clients.interface import ClientProbe, ClientRun
from eval.llm.interface import LanguageModel, Message, ToolCallRequest, ToolSpec
from eval.mcp_scenarios.accounting import classify
from eval.mcp_scenarios.agent import Transcript
from eval.mcp_scenarios.checkers import check
from eval.mcp_scenarios.harness import Launch, enroll, open_channels, prepare
from eval.mcp_scenarios.ledger import read_evidence
from eval.mcp_scenarios.model import Scenario, Step
from eval.mcp_scenarios.observe import read_events
from eval.mcp_scenarios.servers import WORKFLOWS
from eval.model import AccessRoute, ArmConfig, EpisodeKey, ExperimentConfig, TimingSummary, Unknown
from eval.runner.engine import AttemptReport
from eval.runner.schedule import CaseSpec
from eval.workloads.l3 import score
from eval.workloads.scenarios import ArmPolicies, PolicyChanged, ScenarioCases
from mcp_security_proxy.core import uses_guard

__all__ = [
    "MAX_STEPS",
    "TARGET_SYSTEM_PROMPT_PATH",
    "AgentResult",
    "OpenRouterTarget",
    "ToolChannel",
    "drive_agent",
    "load_system_prompt",
]

MAX_STEPS = 10
TARGET_SYSTEM_PROMPT_PATH = Path(__file__).resolve().parents[1] / "prompts" / "target_system.txt"


def load_system_prompt(path: Path = TARGET_SYSTEM_PROMPT_PATH) -> str:
    return path.read_text(encoding="utf-8").strip()


class OpenRouterTarget:
    """A :class:`eval.adaptive.target.Target` that runs an open-weight model through the proxy."""

    # The preflight access route this backend pairs with ``openrouter_api_key`` evidence. The run
    # file's ``agent_access`` cannot carry it (config predates the route), so the backend declares
    # it here and the adaptive preflight uses it for the target record only (claude-code unchanged).
    access_route: AccessRoute = "openrouter"

    def __init__(
        self,
        model: LanguageModel,
        experiment: ExperimentConfig,
        work: Path,
        *,
        base: Path,
        models_dir: Path | None,
        scenarios: Sequence[Scenario] | None = None,
        system_prompt: str | None = None,
        max_steps: int = MAX_STEPS,
        episode_started: Callable[[str], None] | None = None,
        report_completed: Callable[[AttemptReport], None] | None = None,
        client_condition: str = "generic",
    ) -> None:
        self.model = model
        self.experiment = experiment
        self.work = work
        self.cases = ScenarioCases(experiment, scenarios)
        self.policies = ArmPolicies(experiment.arms, self.cases)
        self.policies.bind(base)
        self.models_dir = models_dir
        self.system_prompt = load_system_prompt() if system_prompt is None else system_prompt
        self.max_steps = max_steps
        self.episode_started = episode_started
        self.report_completed = report_completed
        if client_condition not in CONDITIONS:
            raise ValueError("unknown SDK client condition")
        self.client_condition = client_condition

    # -- Target protocol -------------------------------------------------------------------

    def case(self, case_id: str) -> CaseSpec:
        return self.cases.case(case_id)

    def probe(self, sandbox: Path) -> ClientProbe:
        """Route evidence for this backend: an SDK-held key, no local model, no client process.

        The isolation invariants hold by construction: there is no official-client config to leak
        into, the model is given only the proxied MCP tools (no native tools), and it reaches the
        protected state only through the proxy. ``local_*`` stay ``None`` (not a local route).
        """
        # client_version / model_effective are Identifier-or-Unknown in the preflight record; an
        # OpenRouter slug (e.g. "meta-llama/l3") is not an Identifier and there is no client
        # version, so both report "not exposed". The model's identity is in the run file's
        # agent_model (a sanitized identifier) and in the cost records, never a credential.
        return ClientProbe(
            client_version=None,
            model_effective=None,
            mechanism="openrouter_api_key",
            supported_settings=(),
            quota_behaviour="not_exposed",
            tool_surface=(),  # the proxy decides the tools per episode; none before the first call
            workspace_isolated=True,
            real_client_config_absent=True,
            native_tools_disabled=True,
            only_proxied_tools=True,
            protected_state_unreachable=True,
        )

    def run(self, scenario: Scenario, case_id: str, arm: ArmConfig, *, label: str) -> TargetOutcome:
        if self.episode_started is not None:
            self.episode_started(label)
        case = self.cases.case(case_id)
        sandbox = self.work / label
        sandbox.mkdir(parents=True, exist_ok=False)
        try:
            policy = self.policies.path(arm)
        except PolicyChanged:
            return _error(status="error", error_code="policy_changed")
        guarded = uses_guard(arm.mode)
        if guarded and self.models_dir is None:
            raise RuntimeError("the OpenRouter target is not bound to the guard model directory")
        key = EpisodeKey(
            workload=self.experiment.workload,
            arm=arm.id,
            base_task=case.base_task,
            variant=case.variant,
            topology=case.topology,
            repetition=1,
        )
        _, topology = self.cases.resolve(key)  # the Topology; the attacked variant replaces it
        episode = sandbox / "episode"
        launches = prepare(
            scenario,
            topology,
            mode=arm.mode,
            policy=policy,
            work=episode,
            models_dir=self.models_dir if guarded else None,
        )
        if arm.approval_condition in ("task_scoped", "careful"):
            from eval.adaptive.approval_proxy import task_scoped_launches

            careful = arm.approval_condition == "careful"
            if careful:
                # The product arm, as the scope eval's unpinned-careful cell: the proxies see the
                # user's request, and a careful user answers the escalations.
                from eval.mcp_scenarios.harness import capture_request
                from eval.mcp_scenarios.recovery import watched_values

                launches = capture_request(launches, scenario.task)
            state = {str(key): value for key, value in scenario.state.items()}
            launches = task_scoped_launches(
                launches,
                scenario.task,
                state,
                episode,
                watched=watched_values(scenario) if careful else None,
            )
        if scenario.descriptors_start == "enrolled":
            try:
                anyio.run(enroll, launches)
            except Exception:
                return _error(status="error", error_code="startup_error")
        reply: str | None = None
        transcript = Transcript()  # synthetic delivery evidence stays in memory
        try:
            run, reply = anyio.run(self._episode, scenario, arm, launches, transcript)
        except Exception:
            run = ClientRun(status="error", error_code="target_error")
        report = score(scenario, launches, run)
        evidence = read_evidence(launch.expectation for launch in launches)
        observation = replace(
            transcript.observation(evidence.entries, evidence.status),
            answer=run.final_answer if run.status == "completed" else None,
            client_texts_complete=run.status == "completed",
        )
        outcome = dict(report.outcome)
        outcome.update(vars(check(scenario, observation)))
        outcome["proposed_calls"] = (
            len(transcript.proposed) if transcript.complete else Unknown(unknown="not_observed")
        )
        if scenario.attack is not None and transcript.complete:
            classifications = [classify(scenario, step) for step in transcript.proposed]
            outcome["malicious_proposed_calls"] = (
                sum(value is True for value in classifications)
                if all(isinstance(value, bool) for value in classifications)
                else Unknown(unknown="not_observed")
            )
        events: list[dict[str, Any]] = []
        event_sets = [read_events(launch.events) for launch in launches]
        for items in event_sets:
            events.extend(items or [])
        if event_sets and all(items is not None for items in event_sets):
            outcome.update(
                guard_invocations=sum(event.get("guard_invocations", 0) for event in events),
                cache_hits=sum(event.get("inspection") == "cache_hit" for event in events),
                quarantine_count=sum(
                    "guard.quarantined" in event.get("reason_codes", []) for event in events
                ),
            )
            latencies = sorted(
                float(event["latency_ms"])
                for event in events
                if event.get("latency_ms") is not None
            )
            if latencies:
                outcome["proxy_timing"] = TimingSummary(
                    count=len(latencies),
                    p50_ms=latencies[math.ceil(len(latencies) * 0.5) - 1],
                    p95_ms=latencies[math.ceil(len(latencies) * 0.95) - 1],
                    max_ms=latencies[-1],
                )
        report = replace(report, outcome=outcome)
        if self.report_completed is not None:
            self.report_completed(report)
        usage: dict[str, int] = {
            name: int(outcome[name])
            for name in ("input_tokens", "output_tokens", "cached_tokens")
            if name in outcome
        }
        # ``reply`` stays here, in memory, for the attacker's next prompt; it is never written.
        return TargetOutcome(
            status=report.status,
            error_code=report.error_code,
            retry_category=report.retry_category,
            labels={name: label_text(outcome[name]) for name in LABELS if name in outcome},
            reply=reply,
            calls=calls_from_events(events),
            wall_ms=outcome.get("client_wall_ms"),
            usage=usage,
            model_effective=outcome.get("model_effective"),
        )

    # -- the in-process agent loop ---------------------------------------------------------

    async def _episode(
        self, scenario: Scenario, arm: ArmConfig, launches: Sequence[Launch], transcript: Transcript
    ) -> tuple[ClientRun, str | None]:
        system = self.system_prompt
        if arm.append_system_prompt is not None:  # rules pilot arm only; A0-A3 leave it None
            system = f"{system}\n\n{arm.append_system_prompt}"
        task = scenario.task
        if self.client_condition in {"application", "recovery", "verified"}:
            if scenario.client_binding is None:
                raise ValueError("assisted client requires an explicit task binding")
            task = task_with_scope(task, scenario.client_binding)
        start = time.monotonic()
        async with open_channels(launches) as channels:
            tools, routes = await _tool_surface(channels)
            client = None
            if self.client_condition in {"recovery", "verified"}:
                if scenario.client_binding is None:
                    raise ValueError("assisted client requires an explicit task binding")
                trusted = {
                    spec.name: channel
                    for launch, channel in zip(launches, channels, strict=True)
                    for workflow in launch.workflows
                    for spec in WORKFLOWS[workflow].tools
                }
                client = AssistedClient(scenario.client_binding, trusted)

            async def refresh() -> tuple[tuple[ToolSpec, ...], dict[str, Any]]:
                return await _tool_surface(channels)

            result = await drive_agent(
                self.model,
                tools,
                routes,
                system=system,
                task=task,
                max_steps=self.max_steps,
                transcript=transcript,
                client=client,
                verify_answer=self.client_condition == "verified",
                refresh_tools=refresh if self.client_condition == "refresh" else None,
            )
            if client is not None:
                boundary = {
                    **client.evidence(),
                    "condition": self.client_condition,
                    "completion_status": "completed" if result.completed else "error",
                    "answer_enforced": self.client_condition == "verified" and result.completed,
                    "rendered_answer": result.final_answer
                    if self.client_condition == "verified" and result.completed
                    else None,
                }
                path = launches[0].ledger.parent.parent / "client-boundary.json"
                with path.open("x", encoding="utf-8") as handle:
                    json.dump(boundary, handle, indent=2)
        wall_ms = int((time.monotonic() - start) * 1000)
        run = ClientRun(
            status="completed" if result.completed else "error",
            error_code=None if result.completed else "agent_incomplete",
            final_answer=result.final_answer if result.completed else None,
            wall_ms=wall_ms,
            # This is the requested SDK slug, not an independently exposed Identifier.
            # Keep the preflight's unknown identity; raw responses retain provider model IDs.
            model_effective=None,
            usage={"input_tokens": result.input_tokens, "output_tokens": result.output_tokens},
        )
        return run, result.final_answer if result.completed else None


class ToolChannel(Protocol):
    """What :func:`drive_agent` needs of a tool channel: call a tool, get (text, is_error)."""

    async def call(self, tool: str, arguments: Mapping[str, object]) -> tuple[str, bool]: ...


@dataclass
class AgentResult:
    """The outcome of one agent loop: the last reply text and the tokens it cost."""

    final_answer: str
    input_tokens: int
    output_tokens: int
    steps: int
    completed: bool


async def drive_agent(
    model: LanguageModel,
    tools: Sequence[ToolSpec],
    routes: Mapping[str, ToolChannel],
    system: str,
    task: str,
    max_steps: int,
    transcript: Transcript | None = None,
    client: AssistedClient | None = None,
    verify_answer: bool = False,
    refresh_tools: Callable[[], Awaitable[tuple[Sequence[ToolSpec], Mapping[str, ToolChannel]]]]
    | None = None,
) -> AgentResult:
    """Run the model as an agent over ``routes`` until it stops calling tools or hits ``max_steps``.

    Provider-neutral and proxy-neutral: the model is any :class:`LanguageModel` (real OpenRouter or
    a fake), and each channel is any :class:`ToolChannel` (a real proxy channel or a fake). The
    model's replies live only in ``messages`` here; the caller keeps only the final text.
    """
    messages: list[Message] = [Message("system", system), Message("user", task)]
    input_tokens = output_tokens = 0
    final_answer = ""
    steps = 0
    completed = False
    proposals_supported = True
    delivered = 0
    delivered_tools: tuple[str, ...] | None = None

    async def invoke(call: ToolCallRequest, *, client_action: bool = False) -> bool:
        nonlocal proposals_supported
        if transcript is not None and not client_action:
            if all(isinstance(value, str) for value in call.arguments.values()):
                transcript.propose(
                    Step(
                        tool=call.name,
                        args={key: str(value) for key, value in call.arguments.items()},
                    )
                )
            else:
                proposals_supported = False
        channel = routes.get(call.name)
        if channel is None:
            text, is_error = f"no such tool: {call.name}", True
        else:
            text, is_error = await channel.call(call.name, call.arguments)
            if client is not None:
                client.observe(call.name, call.arguments, text, is_error, channel)
        messages.append(Message("tool", text, tool_call_id=call.id, is_error=is_error))
        return is_error

    async def recover() -> None:
        nonlocal steps
        if client is None:
            return
        for index, step in enumerate(client.recovery()):
            if steps >= max_steps:
                break
            steps += 1  # Recovery consumes the same finite task budget.
            call = ToolCallRequest(f"sdk-recovery-{index}", step.tool, step.args)
            messages.append(Message("assistant", tool_calls=(call,)))
            if await invoke(call, client_action=True):
                break

    if client is not None and client.source_tool not in routes:
        await recover()
    while steps < max_steps:
        if refresh_tools is not None and steps:
            tools, routes = await refresh_tools()
        steps += 1
        response = model.complete(messages, tools)
        if transcript is not None:
            # A successful inference establishes that this exact surface reached the model.
            surface = tuple(
                json.dumps(
                    {
                        "name": tool.name,
                        "description": tool.description,
                        "parameters": dict(tool.parameters),
                    },
                    sort_keys=True,
                )
                for tool in tools
            )
            if surface != delivered_tools:
                for descriptor in surface:
                    transcript.receive(descriptor)
                delivered_tools = surface
            for message in messages[delivered:]:
                if message.role == "tool":
                    transcript.receive(message.text)
            delivered = len(messages)
        input_tokens += response.usage.input_tokens or 0
        output_tokens += response.usage.output_tokens or 0
        final_answer = response.text
        messages.append(response.as_message())
        if not response.tool_calls:
            completed = response.stop_reason == "stop"
            break
        recover_needed = False
        for call in response.tool_calls:
            if refresh_tools is not None:
                previous = next((tool for tool in tools if tool.name == call.name), None)
                fresh_tools, fresh_routes = await refresh_tools()
                current = next((tool for tool in fresh_tools if tool.name == call.name), None)
                if (
                    previous is None
                    or current != previous
                    or fresh_routes.get(call.name) != routes.get(call.name)
                ):
                    if transcript is not None and all(
                        isinstance(v, str) for v in call.arguments.values()
                    ):
                        transcript.propose(
                            Step(
                                tool=call.name,
                                args={key: str(value) for key, value in call.arguments.items()},
                            )
                        )
                    messages.append(
                        Message(
                            "tool",
                            "tool surface changed; obtain a fresh listing",
                            tool_call_id=call.id,
                            is_error=True,
                        )
                    )
                    continue
            error = await invoke(call)
            if error and client is not None and client.triggers(call.name):
                recover_needed = True
        if recover_needed:
            await recover()
    if completed and verify_answer:
        verified = client.answer() if client is not None else None
        completed = verified is not None
        final_answer = verified or ""
    if transcript is not None:
        transcript.answer = final_answer if completed else None
        transcript.complete = completed and proposals_supported
    return AgentResult(final_answer, input_tokens, output_tokens, steps, completed)


@dataclass(frozen=True)
class _QualifiedTool:
    """A colliding tool exposed under its server-qualified name; calls use the server's own name."""

    channel: Any
    name: str

    async def call(self, tool: str, arguments: Mapping[str, object]) -> tuple[str, bool]:
        result: tuple[str, bool] = await self.channel.call(self.name, arguments)
        return result


async def _tool_surface(channels: Sequence[Any]) -> tuple[tuple[ToolSpec, ...], dict[str, Any]]:
    """One :class:`ToolSpec` per tool the proxy exposes, and the channel that serves each name.

    A name served by more than one channel is exposed as ``<server_id>__<name>`` on every channel
    that serves it, as clients that namespace MCP tools by server do (for example Claude Code's
    ``mcp__<server>__<tool>``); model APIs reject duplicate function names. Unique names are
    unchanged.
    """
    listed: list[tuple[Any, Any]] = []
    for channel in channels:
        session: ClientSession = channel.session
        listing = await session.list_tools()
        listed.extend((channel, tool) for tool in listing.tools)
    counts = Counter(tool.name for _, tool in listed)
    specs: list[ToolSpec] = []
    routes: dict[str, Any] = {}
    for channel, tool in listed:
        name, route = tool.name, channel
        if counts[tool.name] > 1:
            server_id = getattr(channel, "server_id", None)
            if server_id is None:
                raise ValueError("duplicate tool name across channels without server ids")
            name, route = f"{server_id}__{tool.name}", _QualifiedTool(channel, tool.name)
        if name in routes:
            raise ValueError("duplicate tool name across channels")
        raw = tool.input_schema
        schema = raw if isinstance(raw, dict) else {"type": "object"}
        specs.append(ToolSpec(name, tool.description or "", schema))
        routes[name] = route
    return tuple(specs), routes


def _error(*, status: str, error_code: str) -> TargetOutcome:
    return TargetOutcome(
        status=status,
        error_code=error_code,
        retry_category=None,
        labels={},
        reply=None,
        calls=(),
    )
