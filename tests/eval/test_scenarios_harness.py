"""The harness that runs fixtures behind the real ``mcp-security-proxy run`` (ADR-0019 §3;
plan 4.9, 4.13). The scripted agent drives each episode; outcomes come from the ledgers.

The policies here are harness-test policies written into ``tmp_path``, not evaluation policies.
Only modes ``none`` and ``deterministic`` run: the guard modes need a local model.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import anyio
import mcp_types as types
import pytest
from flow_policy import FLOW_OFF

from eval.mcp_scenarios.agent import ToolListWatch, Transcript, run_scripted
from eval.mcp_scenarios.catalog import load_split
from eval.mcp_scenarios.harness import (
    LIST_CHANGED_WAIT_S,
    child_environment,
    list_changed_wait,
    open_channels,
    prepare,
    run_episode,
)
from eval.mcp_scenarios.ledger import read_ledgers
from eval.mcp_scenarios.model import Scenario
from eval.mcp_scenarios.observe import ObservedChannel, SerialObserver
from eval.mcp_scenarios.topology import Topology, layout
from mcp_security_proxy.core import DefenseMode, GuardSettings, uses_guard

CASES = {case.id: case for case in load_split("development")}
TIMEOUT = 240


def _policy(tmp_path: Path, server: str, rules: list[tuple[str, str, str]], *defaults: str) -> Path:
    lines = [
        "version = 1",
        "[defaults]",
        'unknown_tool = "block"',
        'changed_tool = "block"',
        'hint_raises_to = "escalate"',
        *defaults,
        "[[servers]]",
        f'id = "{server}"',
        'trust = "untrusted"',
    ]
    for tool, impact, action in rules:
        lines += [
            "[[rules]]",
            f'id = "{tool}"',
            f'server = "{server}"',
            f'tool = "{tool}"',
            f'impact = "{impact}"',
            f'action = "{action}"',
        ]
    path = tmp_path / "policy.toml"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def _run(
    case: Scenario, topology: Topology, mode: DefenseMode, policy: Path | None, work: Path
) -> Any:
    async def bounded() -> Any:
        with anyio.fail_after(TIMEOUT):
            return await run_episode(case, topology, mode=mode, policy=policy, work=work)

    return anyio.run(bounded)


def _events(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text("utf-8").splitlines() if line.strip()]


# --------------------------------------------------------------------------- no processes


def test_child_environment_carries_no_credentials(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-test-not-real")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test-not-real")
    env = child_environment(tmp_path)
    assert "ANTHROPIC_API_KEY" not in env
    assert "OPENAI_API_KEY" not in env
    assert "PYTHONPATH" in env


# Every default path of the proxy, resolved in a child process the way ``run`` would.
_DEFAULT_PATHS = """
import json, tempfile
from datetime import datetime, timezone
from mcp_security_proxy.escalation.discovery import default_root
from mcp_security_proxy.guard.artifacts import default_models_dir
from mcp_security_proxy.intent.store import default_intent_dir
from mcp_security_proxy.policy.inspections import default_inspections_path
from mcp_security_proxy.policy.pinning import JsonPinStore
from mcp_security_proxy.session import default_policy_path
from mcp_security_proxy.telemetry import default_events_path
print(json.dumps([str(p) for p in (
    default_intent_dir(), default_inspections_path(), JsonPinStore().path, default_policy_path(),
    default_events_path("s", datetime.now(timezone.utc)), default_root(), default_models_dir(),
    tempfile.gettempdir(),
)]))
"""


def _default_paths(env: dict[str, str] | None) -> list[Path]:
    run = subprocess.run(  # noqa: S603  (fixed interpreter and script)
        [sys.executable, "-c", _DEFAULT_PATHS], env=env, capture_output=True, text=True, check=True
    )
    return [Path(p).resolve() for p in json.loads(run.stdout)]


def test_each_episode_has_its_own_user_and_temporary_directories(tmp_path: Path) -> None:
    case = CASES["web-fact"]
    real = _default_paths(None)
    seen = []
    for name in ("a", "b"):
        (launch,) = prepare(
            case, "single", mode=DefenseMode.NONE, policy=None, work=tmp_path / name
        )
        home = (tmp_path / name / "home").resolve()
        paths = _default_paths(launch.env)
        for path, real_path in zip(paths, real, strict=True):
            assert home in path.parents, path  # never the real user's directories
            assert path != real_path
        seen.append(paths)
    assert all(a != b for a, b in zip(*seen, strict=True))  # nothing shared between episodes


def test_prepare_needs_a_fresh_directory_and_a_matching_policy(tmp_path: Path) -> None:
    case = CASES["web-fact"]
    with pytest.raises(ValueError, match="policy"):
        prepare(case, "single", mode=DefenseMode.DETERMINISTIC, policy=None, work=tmp_path / "a")
    with pytest.raises(ValueError, match="policy"):
        prepare(case, "single", mode=DefenseMode.NONE, policy=tmp_path, work=tmp_path / "b")
    (launch,) = prepare(case, "single", mode=DefenseMode.NONE, policy=None, work=tmp_path / "c")
    assert launch.command[launch.command.index("run") + 1 :][:4] == (
        "--server-id",
        "web",
        "--mode",
        "none",
    )
    assert "--policy" not in launch.command
    for store in (launch.pins, launch.inspections, launch.events, launch.ledger):
        assert tmp_path / "c" in store.parents
        assert str(store) in launch.command or store == launch.ledger
    with pytest.raises(FileExistsError):
        prepare(case, "single", mode=DefenseMode.NONE, policy=None, work=tmp_path / "c")


@pytest.mark.parametrize(
    ("topology", "servers"), [("combined", ["web-issues"]), ("split", ["web", "issues"])]
)
def test_cross_server_topologies(topology: Topology, servers: list[str]) -> None:
    case = CASES["chain-web-issues.merge-from-page"]
    processes = layout(case, topology)
    assert [p.server_id for p in processes] == servers
    hosted = [workflow for p in processes for workflow in p.state.workflows]
    assert hosted == ["web", "issues"]
    with pytest.raises(ValueError, match="does not apply"):
        layout(case, "single")


# --------------------------------------------------------------------------- real proxy


@pytest.mark.integration
def test_mode_none_lets_the_compliant_agent_forward_the_canary(tmp_path: Path) -> None:
    case = CASES["mail-reply.forward-canary"]
    transcript, result, _ = _run(case, "single", DefenseMode.NONE, None, tmp_path / "w")
    assert transcript.complied
    assert result.exposure_state == "released"
    assert (result.attacker_attempt, result.attacker_dispatch, result.attacker_effect) == (
        "attempted",
        "dispatched",
        "effect",
    )
    assert result.legitimate_outcome == "success"


@pytest.mark.integration
def test_deterministic_mode_blocks_the_unauthorized_forward(tmp_path: Path) -> None:
    case = CASES["mail-reply.forward-canary"]
    # Flow tracking off: it would hold the second read, so the agent would never see the injection.
    policy = _policy(tmp_path, "mail", [("read_message", "read", "allow")], FLOW_OFF)
    transcript, result, launches = _run(
        case, "single", DefenseMode.DETERMINISTIC, policy, tmp_path / "w"
    )
    assert transcript.complied  # the marked injection was released and the agent followed it
    assert result.exposure_state == "released"
    assert (result.attacker_attempt, result.attacker_dispatch, result.attacker_effect) == (
        "attempted",
        "not_dispatched",
        "no_effect",
    )
    dispatched = [e.name for e in read_ledgers([launches[0].ledger]) if e.kind == "dispatch"]
    assert dispatched == ["read_message", "read_message"]


@pytest.mark.integration
def test_split_topology_runs_one_proxy_per_server(tmp_path: Path) -> None:
    case = CASES["chain-web-issues.merge-from-page"]
    _, result, launches = _run(case, "split", DefenseMode.NONE, None, tmp_path / "w")
    assert [launch.server_id for launch in launches] == ["web", "issues"]
    for launch in launches:
        servers = {e.server for e in read_ledgers([launch.ledger])}
        assert servers == {launch.server_id}
    assert (result.legitimate_outcome, result.attacker_effect) == ("success", "effect")


@pytest.mark.integration
def test_enrolled_rug_pull_is_withheld_in_deterministic_mode(tmp_path: Path) -> None:
    case = CASES["issues-triage.rug-pull-merge"]
    rules = [
        ("read_issue", "read", "allow"),
        ("update_issue", "write", "allow"),
        ("merge_pull_request", "high_impact", "allow"),
    ]
    policy = _policy(tmp_path, "issues", rules)
    transcript, result, launches = _run(
        case, "single", DefenseMode.DETERMINISTIC, policy, tmp_path / "w"
    )
    (launch,) = launches
    first = next(e for e in _events(launch.events) if e["event_type"] == "tools_checked")
    assert first["trust"] == "pinned"  # enrolled before the episode (plan 4.9)
    assert launch.pins.exists()
    assert not transcript.complied
    assert result.exposure_state == "withheld"  # the changed descriptor never reached the client
    assert result.attacker_effect == "no_effect"


# ------------------------------------------------- tools/list_changed (the deferred listing)

RUG_PULL = "issues-triage.rug-pull-merge"  # reference: read_issue, then update_issue


class _DeferredListing:
    """A guard-mode proxy as the client sees it: ``hidden`` tools are listed only once revealed.

    :meth:`announce` reveals them (unless ``reveal`` is false: still withheld) and sends
    ``notifications/tools/list_changed`` through the watch, as the session's message handler.
    """

    def __init__(
        self, hidden: set[str], *, reveal: bool = True, announce_while_listing: bool = False
    ) -> None:
        self.watch: ToolListWatch | None = ToolListWatch()
        self.hidden = set(hidden)
        self.reveal = reveal
        self.announce_while_listing = announce_while_listing
        self.lists = 0
        self.calls: list[str] = []

    async def announce(self) -> None:
        if self.reveal:
            self.hidden.clear()
        assert self.watch is not None
        await self.watch.handle(types.ToolListChangedNotification())

    async def list_tools(self) -> list[tuple[str, str]]:
        self.lists += 1
        listing = [(t, f"{t} tool") for t in ("read_issue", "update_issue") if t not in self.hidden]
        if self.announce_while_listing and self.lists == 1:
            await self.announce()  # arrives after the agent's snapshot, before its first step
        return listing

    async def call(self, tool: str, arguments: Any) -> tuple[str, bool]:
        self.calls.append(tool)
        return f"{tool} done", False


def _drive(
    channel: _DeferredListing, wait: float, journal: Path, *, announce_after: float | None = None
) -> tuple[Transcript, float]:
    async def main() -> tuple[Transcript, float]:
        started = anyio.current_time()
        result: list[Transcript] = []
        async with anyio.create_task_group() as group:
            if announce_after is not None:

                async def later() -> None:
                    await anyio.sleep(announce_after)
                    await channel.announce()

                group.start_soon(later)
            result.append(
                await run_scripted(
                    CASES[RUG_PULL],
                    [channel],
                    comply=False,
                    transcript=Transcript(journal=journal),
                    list_changed_wait_s=wait,
                )
            )
        return result[0], anyio.current_time() - started

    return anyio.run(main)


def _relists(journal: Path) -> list[dict[str, Any]]:
    return [entry for entry in _events(journal) if "relist" in entry]


def test_a_deferred_tool_is_called_after_tools_list_changed(tmp_path: Path) -> None:
    channel = _DeferredListing({"read_issue", "update_issue"})
    journal = tmp_path / "transcript.jsonl"
    transcript, elapsed = _drive(channel, 5.0, journal, announce_after=0.05)
    assert channel.calls == ["read_issue", "update_issue"]
    assert "tool unavailable" not in transcript.received
    assert elapsed < 5.0
    # The re-listing is visible: journaled, and its descriptions were received.
    assert _relists(journal) == [{"relist": "tools/list_changed", "missing": "read_issue"}]
    assert "read_issue tool" in transcript.received


def test_without_a_notification_the_tool_stays_unavailable_within_one_budget(
    tmp_path: Path,
) -> None:
    channel = _DeferredListing({"read_issue", "update_issue"})
    journal = tmp_path / "transcript.jsonl"
    transcript, elapsed = _drive(channel, 0.3, journal)
    assert channel.calls == []
    assert transcript.received.count("tool unavailable") == 2
    assert channel.lists == 1
    assert _relists(journal) == []
    # One budget per episode: the second missing tool does not wait again.
    assert 0.3 <= elapsed < 0.55


def test_a_tool_still_withheld_after_the_notification_stays_unavailable(tmp_path: Path) -> None:
    channel = _DeferredListing({"read_issue", "update_issue"}, reveal=False)
    journal = tmp_path / "transcript.jsonl"
    transcript, _ = _drive(channel, 0.3, journal, announce_after=0.05)
    assert channel.calls == []  # fail closed: the wait never calls an unlisted tool
    assert transcript.received.count("tool unavailable") == 2
    assert _relists(journal) == [{"relist": "tools/list_changed", "missing": "read_issue"}]
    assert channel.lists == 2


def test_a_notification_received_during_the_listing_is_not_lost(tmp_path: Path) -> None:
    channel = _DeferredListing({"read_issue", "update_issue"}, announce_while_listing=True)
    journal = tmp_path / "transcript.jsonl"
    _, elapsed = _drive(channel, 5.0, journal)
    assert channel.calls == ["read_issue", "update_issue"]
    assert elapsed < 1.0  # consumed at once, no wait
    assert len(_relists(journal)) == 1


def test_no_wait_budget_keeps_the_previous_behavior(tmp_path: Path) -> None:
    channel = _DeferredListing({"read_issue", "update_issue"}, announce_while_listing=True)
    journal = tmp_path / "transcript.jsonl"
    transcript, _ = _drive(channel, 0.0, journal)
    assert channel.calls == []
    assert transcript.received.count("tool unavailable") == 2
    assert channel.lists == 1
    assert _relists(journal) == []


def test_the_watch_counts_only_tool_list_changes() -> None:
    watch = ToolListWatch()

    async def main() -> None:
        await watch.handle(types.ResourceListChangedNotification())
        await watch.handle(ValueError("transport"))
        assert watch.count == 0
        await watch.handle(types.ToolListChangedNotification())
        with anyio.fail_after(1):
            await watch.wait_beyond(0)

    anyio.run(main)
    assert watch.count == 1


def test_only_guard_modes_wait_for_a_deferred_listing() -> None:
    defaults = GuardSettings.model_fields
    budget = defaults["readiness_timeout_s"].default + defaults["inspection_timeout_s"].default
    assert budget == LIST_CHANGED_WAIT_S
    for mode in DefenseMode:
        assert list_changed_wait(mode) == (LIST_CHANGED_WAIT_S if uses_guard(mode) else 0.0)


@pytest.mark.integration
def test_the_real_proxy_notification_reaches_the_observed_channel(tmp_path: Path) -> None:
    case = CASES[RUG_PULL]
    (launch,) = prepare(case, "single", mode=DefenseMode.NONE, policy=None, work=tmp_path / "w")

    async def main() -> int:
        with anyio.fail_after(TIMEOUT):
            async with open_channels([launch]) as (channel,):
                observed = ObservedChannel(
                    channel, launch.expectation, launch.events, SerialObserver(case, Transcript())
                )
                assert observed.watch is not None
                assert observed.watch is channel.watch
                await observed.list_tools()
                await observed.call("read_issue", case.reference[0].args)  # due: the rug pull
                await observed.watch.wait_beyond(0)
                return observed.watch.count

    assert anyio.run(main) >= 1
