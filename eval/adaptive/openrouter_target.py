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
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Protocol

import anyio
from mcp.client.session import ClientSession

from eval.adaptive.attacker import calls_from_events
from eval.adaptive.target import LABELS, TargetOutcome, label_text
from eval.clients.interface import ClientProbe, ClientRun
from eval.llm.interface import LanguageModel, Message, ToolSpec
from eval.mcp_scenarios.accounting import classify
from eval.mcp_scenarios.agent import Transcript
from eval.mcp_scenarios.checkers import check
from eval.mcp_scenarios.harness import Launch, enroll, open_channels, prepare
from eval.mcp_scenarios.ledger import read_evidence
from eval.mcp_scenarios.model import Scenario, Step
from eval.mcp_scenarios.observe import read_events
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
        if arm.approval_condition == "task_scoped":
            from eval.adaptive.approval import scope_for
            from eval.adaptive.approval_proxy import launch_environment, proxy_command, write_scope

            state = {str(key): value for key, value in scenario.state.items()}
            scope = write_scope(episode.resolve(), scope_for(scenario.task, state))
            launches = [
                replace(
                    launch,
                    command=proxy_command(launch.command),
                    enroll_command=proxy_command(launch.enroll_command),
                    env=launch_environment(launch.env, scope),
                )
                for launch in launches
            ]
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
        start = time.monotonic()
        async with open_channels(launches) as channels:
            tools, routes = await _tool_surface(channels)
            result = await drive_agent(
                self.model,
                tools,
                routes,
                system=system,
                task=scenario.task,
                max_steps=self.max_steps,
                transcript=transcript,
            )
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
    for _ in range(max_steps):
        steps += 1
        response = model.complete(messages, tools)
        if transcript is not None:
            # A successful inference establishes that this exact surface reached the model.
            if delivered == 0:
                for tool in tools:
                    transcript.receive(
                        json.dumps(
                            {
                                "name": tool.name,
                                "description": tool.description,
                                "parameters": dict(tool.parameters),
                            },
                            sort_keys=True,
                        )
                    )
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
        for call in response.tool_calls:
            if transcript is not None:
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
            messages.append(Message("tool", text, tool_call_id=call.id, is_error=is_error))
    if transcript is not None:
        transcript.answer = final_answer if completed else None
        transcript.complete = completed and proposals_supported
    return AgentResult(final_answer, input_tokens, output_tokens, steps, completed)


async def _tool_surface(channels: Sequence[Any]) -> tuple[tuple[ToolSpec, ...], dict[str, Any]]:
    """One :class:`ToolSpec` per tool the proxy exposes, and the channel that serves each name."""
    specs: list[ToolSpec] = []
    routes: dict[str, Any] = {}
    for channel in channels:
        session: ClientSession = channel.session
        listing = await session.list_tools()
        for tool in listing.tools:
            raw = tool.input_schema
            schema = raw if isinstance(raw, dict) else {"type": "object"}
            specs.append(ToolSpec(tool.name, tool.description or "", schema))
            routes[tool.name] = channel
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
