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
import pytest

from eval.mcp_scenarios.catalog import load_split
from eval.mcp_scenarios.harness import child_environment, prepare, run_episode
from eval.mcp_scenarios.ledger import read_ledgers
from eval.mcp_scenarios.model import Scenario
from eval.mcp_scenarios.topology import Topology, layout
from mcp_security_proxy.core import DefenseMode

CASES = {case.id: case for case in load_split("development")}
TIMEOUT = 240


def _policy(tmp_path: Path, server: str, rules: list[tuple[str, str, str]]) -> Path:
    lines = [
        "version = 1",
        "[defaults]",
        'unknown_tool = "block"',
        'changed_tool = "block"',
        'hint_raises_to = "escalate"',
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
    policy = _policy(tmp_path, "mail", [("read_message", "read", "allow")])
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
