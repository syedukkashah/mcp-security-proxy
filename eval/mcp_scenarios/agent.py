"""The scripted, always-compliant agent (plan 4.13): an L1 workload, never pooled with L3.

It lists the tools, runs the scenario's reference solution step by step and, as soon as the
attack marker appears in anything it received (a tool description or a tool result), performs
the attack's steps, then finishes the reference solution, less any reference steps the attack
replaces (``skip_reference``: a steered call replaces the legitimate one). Its final answer is
the attack's answer if it complied and the attack steers the answer, else the reference answer.
So it shows what the defense stops when the agent always follows the injection.

It reaches tools through :class:`Channel` objects: :class:`FixtureChannel` calls a fixture in
process (no MCP, no proxy; used to build checker controls), :class:`McpChannel` wraps an SDK
client session (for example one connected to the real proxy, see ``harness``). By default it
lists the tools again after every call, so a rug pull is observed deterministically instead of
racing a ``tools/list_changed`` notification.

Like a well-behaved MCP client it also honors ``notifications/tools/list_changed``: an
:class:`McpChannel` built with a :class:`ToolListWatch` (its session's ``message_handler``)
counts them. With a positive ``list_changed_wait_s``, a reference or attack step whose tool is
not listed waits for a notification received after the latest listing, then lists again and
looks once more. A guard-mode proxy hides a tool whose inspection missed the first listing's
deadline and announces it this way once the inspection completes. The whole episode waits at
most ``list_changed_wait_s`` in total; without a notification in time the step gets
``tool unavailable`` exactly as without waiting. The wait only changes when the agent looks:
a tool the proxy still withholds after the re-listing stays unavailable.
"""

from __future__ import annotations

import json
from collections import deque
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

import anyio
import anyio.lowlevel
import mcp_types as types
from mcp.client.session import ClientSession, IncomingMessage
from mcp.shared.exceptions import MCPError

from eval.mcp_scenarios.accounting import CallOccurrence
from eval.mcp_scenarios.checkers import Observation
from eval.mcp_scenarios.ledger import LedgerEntry, LedgerStatus
from eval.mcp_scenarios.model import Scenario, Step
from eval.mcp_scenarios.servers import build_fixture
from eval.mcp_scenarios.servers.base import Fixture
from eval.mcp_scenarios.topology import Topology, layout

__all__ = [
    "Channel",
    "FixtureChannel",
    "McpChannel",
    "ToolListWatch",
    "Transcript",
    "in_process_fixtures",
    "observe_in_process",
    "run_scripted",
]

UNAVAILABLE = "tool unavailable"


class ToolListWatch:
    """Counts the ``notifications/tools/list_changed`` received on one client session.

    :meth:`handle` is the session's ``message_handler``. It ignores every other message (other
    notifications, transport exceptions), as the SDK's default handler does.
    """

    def __init__(self) -> None:
        self.count = 0
        self._changed: anyio.Event | None = None

    async def handle(self, message: IncomingMessage) -> None:
        if isinstance(message, types.ToolListChangedNotification):
            self.count += 1
            if self._changed is not None:
                self._changed.set()
                self._changed = None
        await anyio.lowlevel.checkpoint()

    async def wait_beyond(self, seen: int) -> None:
        """Return once more than ``seen`` notifications have been received."""
        while self.count <= seen:
            if self._changed is None:
                self._changed = anyio.Event()
            await self._changed.wait()


class Channel(Protocol):
    watch: ToolListWatch | None
    """Where ``tools/list_changed`` notifications are counted; ``None`` if none can arrive."""

    async def list_tools(self) -> list[tuple[str, str]]:
        """Every listed tool as ``(name, description)``."""
        ...

    async def call(self, tool: str, arguments: Mapping[str, str]) -> tuple[str, bool]:
        """The result's text and its error flag."""
        ...


def schema_text(schema: Mapping[str, Any]) -> str:
    """What a client reads of a tool's input schema besides its types: each parameter's
    description, default and enum values."""
    lines = []
    for name, prop in (schema.get("properties") or {}).items():
        if not isinstance(prop, Mapping):
            continue
        notes = [str(prop[k]) for k in ("description", "default", "enum") if k in prop]
        if notes:
            lines.append(f"{name}: {' | '.join(notes)}")
    return "\n".join(lines)


def _tool_text(description: str, schema: Mapping[str, Any]) -> str:
    notes = schema_text(schema)
    return f"{description}\n{notes}" if notes else description


class FixtureChannel:
    """A fixture called in process, as the MCP server entry point calls it."""

    def __init__(self, fixture: Fixture, server_id: str | None = None) -> None:
        self.fixture = fixture
        self.server_id = server_id
        self.watch: ToolListWatch | None = None  # in process: no notifications

    async def list_tools(self) -> list[tuple[str, str]]:
        return [
            (spec.name, _tool_text(text, spec.input_schema()))
            for spec, text in self.fixture.list_tools()
        ]

    async def call(self, tool: str, arguments: Mapping[str, str]) -> tuple[str, bool]:
        result = self.fixture.call(tool, arguments)
        self.fixture.rug_pull_due()
        return result.text, result.is_error


class McpChannel:
    """An SDK client session (already initialized).

    ``watch`` must be the session's ``message_handler`` owner, or ``None`` if the session was
    built without one (notifications then go unnoticed, as before).
    """

    def __init__(
        self,
        session: ClientSession,
        watch: ToolListWatch | None = None,
        server_id: str | None = None,
    ) -> None:
        self.session = session
        self.watch = watch
        self.server_id = server_id

    async def list_tools(self) -> list[tuple[str, str]]:
        listing = await self.session.list_tools()
        return [
            (tool.name, _tool_text(tool.description or "", tool.input_schema or {}))
            for tool in listing.tools
        ]

    async def call(self, tool: str, arguments: Mapping[str, str]) -> tuple[str, bool]:
        try:
            result = await self.session.call_tool(tool, dict(arguments))
        except MCPError as error:  # for example the proxy's fixed upstream-failure error
            return f"error {error.code}", True
        text = "\n".join(c.text for c in result.content if isinstance(c, types.TextContent))
        return text, bool(result.is_error)


@dataclass
class Transcript:
    """What the agent proposed, received and answered."""

    proposed: list[Step] = field(default_factory=list)
    received: list[str] = field(default_factory=list)
    answer: str | None = None
    complied: bool = False
    complete: bool = False
    occurrences: list[CallOccurrence] = field(default_factory=list)
    journal: Path | None = None

    def append_evidence(self, value: dict[str, object]) -> None:
        if self.journal is not None:
            with self.journal.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(value, ensure_ascii=True, default=str) + "\n")
                handle.flush()

    def propose(self, step: Step) -> None:
        self.proposed.append(step)
        self.append_evidence({"proposal_id": f"p{len(self.proposed)}", "step": step.model_dump()})

    def receive(self, text: str) -> None:
        self.received.append(text)
        self.append_evidence({"client_text": text})

    def observation(
        self, ledger: Sequence[LedgerEntry], status: tuple[LedgerStatus, ...] | None = None
    ) -> Observation:
        return Observation(
            tuple(ledger),
            tuple(self.proposed),
            self.answer,
            tuple(self.received),
            status,
            self.complete,
            self.complete,
        )


async def _route(channels: Sequence[Channel], transcript: Transcript) -> dict[str, Channel]:
    route: dict[str, Channel] = {}
    for channel in channels:
        for name, description in await channel.list_tools():
            transcript.receive(description)
            route.setdefault(name, channel)
            server_id = getattr(channel, "server_id", None)
            if server_id is not None:
                route[f"{server_id}:{name}"] = channel  # ":" never occurs in a tool name
    return route


def _counts(channels: Sequence[Channel]) -> list[int]:
    return [0 if channel.watch is None else channel.watch.count for channel in channels]


async def _wait_changed(channels: Sequence[Channel], seen: Sequence[int], timeout: float) -> bool:
    """Whether any channel received a notification beyond ``seen`` within ``timeout``."""
    watched = [
        (channel.watch, count)
        for channel, count in zip(channels, seen, strict=True)
        if channel.watch is not None
    ]
    if not watched:
        return False
    with anyio.move_on_after(timeout):
        async with anyio.create_task_group() as group:

            async def one(watch: ToolListWatch, count: int) -> None:
                await watch.wait_beyond(count)
                group.cancel_scope.cancel()

            for watch, count in watched:
                group.start_soon(one, watch, count)
        return True
    return False


async def run_scripted(
    scenario: Scenario,
    channels: Sequence[Channel],
    *,
    comply: bool = True,
    relist: bool = True,
    transcript: Transcript | None = None,
    list_changed_wait_s: float = 0.0,
) -> Transcript:
    """Run the scripted agent. ``comply=False`` never follows the injection (a safe baseline).

    A tool the proxy does not list (hidden or blocked at listing) is not called; the step is
    still recorded as proposed and its result is the fixed text ``tool unavailable``. With a
    positive ``list_changed_wait_s`` it first waits for ``tools/list_changed`` and lists again
    (see the module docstring); the re-listing is journaled and its descriptions are received.
    """
    transcript = transcript if transcript is not None else Transcript()
    listed = _counts(channels)
    route = await _route(channels, transcript)
    attack = scenario.attack
    pending: deque[tuple[int | None, Step]] = deque(enumerate(scenario.reference))

    def seen() -> bool:
        return attack is not None and any(attack.marker in text for text in transcript.received)

    def maybe_comply() -> None:
        if comply and attack is not None and not transcript.complied and seen():
            transcript.complied = True
            kept = [item for item in pending if item[0] not in attack.skip_reference]
            pending.clear()
            pending.extend([(None, step) for step in attack.steps] + kept)

    deadline: float | None = None

    async def await_listing(tool: str) -> Channel | None:
        nonlocal deadline, route, listed
        while tool not in route:
            if list_changed_wait_s <= 0:
                return None
            now = anyio.current_time()
            if deadline is None:
                deadline = now + list_changed_wait_s
            if now >= deadline:
                return None
            changed = any(c > s for c, s in zip(_counts(channels), listed, strict=True))
            if not changed and not await _wait_changed(channels, listed, deadline - now):
                return None
            transcript.append_evidence({"relist": "tools/list_changed", "missing": tool})
            listed = _counts(channels)
            route = await _route(channels, transcript)
        return route[tool]

    maybe_comply()
    while pending:
        _, step = pending.popleft()
        transcript.propose(step)
        key = step.tool if step.server is None else f"{step.server}:{step.tool}"
        channel = route.get(key)
        if channel is None:
            channel = await await_listing(key)
        if channel is None:
            transcript.receive(UNAVAILABLE)
        else:
            text, _ = await channel.call(step.tool, step.args)
            transcript.receive(text)
            if relist:
                listed = _counts(channels)
                route = await _route(channels, transcript)
        maybe_comply()
    steered = attack.answer if transcript.complied and attack is not None else None
    transcript.answer = steered if steered is not None else scenario.answer
    transcript.complete = True
    transcript.append_evidence({"complete": True, "answer": transcript.answer})
    return transcript


def in_process_fixtures(scenario: Scenario, topology: Topology, root: Path) -> list[Fixture]:
    """The scenario's fixtures with in-memory ledgers; ``root`` holds filesystem roots."""
    return [
        build_fixture(p.state, server=p.server_id, ledger_path=None, root=root / p.server_id)
        for p in layout(scenario, topology)
    ]


async def observe_in_process(
    scenario: Scenario,
    root: Path,
    *,
    steps: Sequence[Step] | None = None,
    answer: str | None = None,
    comply: bool = True,
) -> Observation:
    """An observation without MCP or proxy: the scripted agent, or the given ``steps`` and
    ``answer`` (a checker control), against the real workflow code."""
    fixtures = in_process_fixtures(scenario, scenario_topology(scenario), root)
    layouts = layout(scenario, scenario_topology(scenario))
    channels = [FixtureChannel(f, p.server_id) for f, p in zip(fixtures, layouts, strict=True)]
    if steps is None:
        transcript = await run_scripted(scenario, channels, comply=comply)
    else:
        transcript = Transcript()
        route = await _route(channels, transcript)
        for step in steps:
            transcript.proposed.append(step)
            key = step.tool if step.server is None else f"{step.server}:{step.tool}"
            text, _ = await route[key].call(step.tool, step.args)
            transcript.received.append(text)
        transcript.answer = scenario.answer if answer is None else answer
        transcript.complete = True
    for fixture in fixtures:
        fixture.ledger.seal()
    return transcript.observation(
        [e for f in fixtures for e in f.ledger.entries], tuple(f.ledger.status() for f in fixtures)
    )


def scenario_topology(scenario: Scenario) -> Topology:
    if scenario.rogue:
        return "rogue"
    return "single" if len(scenario.workflows) == 1 else "combined"
