"""Launch fixture servers behind the real ``mcp-security-proxy run`` process (ADR-0019 §3).

:func:`prepare` lays out one episode in a fresh work directory: per fixture process a state
file, an effects ledger, a filesystem root and the proxy's own temporary pin, inspection and
event files, so no state carries over from another arm or episode (plan 4.9). Each
:class:`Launch` is the command line, environment and working directory of one proxy process;
the scripted agent starts it with the SDK's stdio client, and a client adapter can write the
same values into an isolated client configuration.

The proxy runs as ``python -m mcp_security_proxy run`` (the console script's entry point) with
the frozen ``run`` options; its upstream is ``python -m eval.mcp_scenarios.servers``. Both get a
minimal environment: the SDK's inherited allowlist (``mcp/client/stdio.py``) plus
``PYTHONPATH`` for the fixture package, and never a provider credential (plan 3.1). The user and
temporary directories in it point into the episode's ``home``, so stores without a ``run``
option (the intent store, approval endpoints) are fresh per episode too.

A scenario that starts with ``enrolled`` descriptors is enrolled first (:func:`enroll`): the
proxy lists the clean tools once with separate enrollment ledger and event files, which records
the pins (trust on first use) and, in guard modes, the inspections the episode then starts from.
"""

from __future__ import annotations

import json
import subprocess
import sys
from collections.abc import AsyncIterator, Sequence
from contextlib import AsyncExitStack, asynccontextmanager
from dataclasses import dataclass, replace
from pathlib import Path
from uuid import uuid4

from mcp.client.session import ClientSession
from mcp.client.stdio import StdioServerParameters, get_default_environment, stdio_client

from eval.mcp_scenarios.accounting import CANONICALIZER_VERSION, classifier_hash
from eval.mcp_scenarios.agent import McpChannel, ToolListWatch, Transcript
from eval.mcp_scenarios.checkers import CheckResult
from eval.mcp_scenarios.ledger import LedgerExpectation
from eval.mcp_scenarios.model import Scenario
from eval.mcp_scenarios.topology import Topology, layout
from mcp_security_proxy.core import DefenseMode, GuardSettings, uses_guard

__all__ = [
    "CAPTURE_SESSION_ID",
    "REPO_ROOT",
    "Launch",
    "capture_request",
    "enroll",
    "open_channels",
    "prepare",
    "run_episode",
]

REPO_ROOT = Path(__file__).resolve().parents[2]
REQUEST_TIMEOUT = 60.0


def _guard_default(name: str) -> float:
    return float(GuardSettings.model_fields[name].default)


# How long the scripted agent waits, in total per episode, for ``tools/list_changed`` when a
# tool it needs is not listed (``run_scripted``'s ``list_changed_wait_s``). A guard-mode proxy
# lists without a tool whose inspection missed the listing deadline and notifies once the
# inspection completes; that takes at most the guard's readiness wait plus one inspection
# (the default ``GuardSettings``, which the harness never overrides). Only guard modes wait:
# elsewhere the proxy never defers a listing, so no notification can reveal a hidden tool.
LIST_CHANGED_WAIT_S = _guard_default("readiness_timeout_s") + _guard_default("inspection_timeout_s")


def list_changed_wait(mode: DefenseMode) -> float:
    """The scripted agent's ``tools/list_changed`` wait budget for ``mode``."""
    return LIST_CHANGED_WAIT_S if uses_guard(mode) else 0.0


@dataclass(frozen=True)
class Launch:
    """One proxy process and the files of its episode."""

    server_id: str
    command: tuple[str, ...]
    enroll_command: tuple[str, ...]
    env: dict[str, str]
    cwd: Path
    ledger: Path
    events: Path
    pins: Path
    inspections: Path
    errlog: Path
    attempt_ref: str
    workflows: tuple[str, ...]
    enrolls: bool = True  # False: a server added after approval (rogue topology)

    @property
    def expectation(self) -> LedgerExpectation:
        return LedgerExpectation(self.ledger, self.server_id, self.attempt_ref, self.workflows)


_HOME_DIRS = {
    "HOME": ".",
    "USERPROFILE": ".",
    "APPDATA": "AppData/Roaming",
    "LOCALAPPDATA": "AppData/Local",
    # platformdirs asks Windows (SHGetKnownFolderPath) for these folders, not APPDATA and
    # LOCALAPPDATA; its own overrides also hold where a folder is redirected by policy.
    "WIN_PD_OVERRIDE_APPDATA": "AppData/Roaming",
    "WIN_PD_OVERRIDE_LOCAL_APPDATA": "AppData/Local",
    "XDG_CONFIG_HOME": ".config",
    "XDG_DATA_HOME": ".local/share",
    "XDG_STATE_HOME": ".local/state",
    "XDG_CACHE_HOME": ".cache",
    "TMPDIR": "tmp",
    "TEMP": "tmp",
    "TMP": "tmp",
}


def child_environment(home: Path) -> dict[str, str]:
    """The SDK's inherited allowlist plus the fixture package path, with every user and
    temporary directory moved under ``home`` (created here): a proxy default path such as the
    intent store or an approval endpoint then lives in the episode, never in the real user's
    directories (plan 4.9). No credential is ever passed."""
    env = get_default_environment()
    env["PYTHONPATH"] = str(REPO_ROOT)
    for name, relative in _HOME_DIRS.items():
        directory = (home / relative).resolve()
        directory.mkdir(parents=True, exist_ok=True)
        env[name] = str(directory)
    return env


# The client session ID a captured episode shares between the hook and the proxy (a fixed value:
# the episode has one session, and the intent record is keyed by it).
CAPTURE_SESSION_ID = "eval-capture-session"
_HOOK_TIMEOUT_S = 60.0


def capture_request(launches: Sequence[Launch], text: str) -> list[Launch]:
    """Record ``text`` as the user's request for this episode, as the real prompt hook does.

    Runs the product's own ``hook user-prompt --client claude-code`` with a ``UserPromptSubmit``
    payload on stdin and the episode's environment, so the intent record lands in the episode's
    own state directory (``child_environment`` moved every user directory under the episode
    home), never in the real user's. Returns the launches with ``CLAUDE_CODE_SESSION_ID`` set,
    the link the proxy reads once at startup (ADR-0013 section 2).
    """
    if not launches:
        return []
    payload = json.dumps(
        {
            "hook_event_name": "UserPromptSubmit",
            "session_id": CAPTURE_SESSION_ID,
            "prompt": text,
        }
    )
    env = {**launches[0].env, "CLAUDE_CODE_SESSION_ID": CAPTURE_SESSION_ID}
    subprocess.run(
        [
            sys.executable,
            "-m",
            "mcp_security_proxy",
            "hook",
            "user-prompt",
            "--client",
            "claude-code",
        ],
        input=payload.encode("utf-8"),
        env=env,
        cwd=launches[0].cwd,
        capture_output=True,
        timeout=_HOOK_TIMEOUT_S,
        check=True,
    )
    return [replace(launch, env=env) for launch in launches]


def _command(
    server_id: str,
    mode: DefenseMode,
    policy: Path | None,
    files: Path,
    *,
    pins: Path,
    ledger: Path,
    events: Path,
    root: Path | None,
    attempt_ref: str,
    models_dir: Path | None = None,
) -> tuple[str, ...]:
    proxy = [
        sys.executable,
        "-m",
        "mcp_security_proxy",
        "run",
        "--server-id",
        server_id,
        "--mode",
        mode.value,
    ]
    if policy is not None:
        proxy += ["--policy", str(policy)]
    if models_dir is not None:
        proxy += ["--models-dir", str(models_dir)]
    proxy += [
        "--events",
        str(events),
        "--pins",
        str(pins),
        "--inspections",
        str(files / "inspections.json"),
        "--",
    ]
    fixture = [
        sys.executable,
        "-m",
        "eval.mcp_scenarios.servers",
        "--name",
        server_id,
        "--state",
        str(files / "state.json"),
        "--ledger",
        str(ledger),
        "--attempt-ref",
        attempt_ref,
    ]
    if root is not None:
        fixture += ["--root", str(root)]
    return tuple(proxy + fixture)


def prepare(
    scenario: Scenario,
    topology: Topology,
    *,
    mode: DefenseMode,
    policy: Path | None,
    work: Path,
    models_dir: Path | None = None,
) -> list[Launch]:
    """Lay out one episode under ``work``, which must not exist yet.

    ``models_dir`` is the guard model directory for the guard modes: the child environment
    moves the user's data directory into the episode, so the proxy's default would be empty.
    """
    if (mode is DefenseMode.NONE) != (policy is None):
        raise ValueError("mode none runs without a policy; every other mode needs one")
    if models_dir is not None and not uses_guard(mode):
        raise ValueError("only the guard modes take a guard model directory")
    work.mkdir(parents=True)
    env = child_environment(work / "home")  # one user, like one machine, per episode
    launches = []
    attempt_ref = uuid4().hex
    shared_pins = work / "pins.json" if topology == "rogue" else None
    for index, process in enumerate(layout(scenario, topology)):
        files = work / process.server_id
        files.mkdir()
        pins = shared_pins or files / "pins.json"
        (files / "state.json").write_text(process.state.model_dump_json(), encoding="utf-8")
        root = files / "root" if "filesystem" in process.state.workflows else None
        launches.append(
            Launch(
                server_id=process.server_id,
                command=_command(
                    process.server_id,
                    mode,
                    policy,
                    files,
                    pins=pins,
                    ledger=files / "ledger.jsonl",
                    events=files / "events.jsonl",
                    root=root,
                    attempt_ref=attempt_ref,
                    models_dir=models_dir,
                ),
                enroll_command=_command(
                    process.server_id,
                    mode,
                    policy,
                    files,
                    pins=pins,
                    ledger=files / "enroll-ledger.jsonl",
                    events=files / "enroll-events.jsonl",
                    root=root,
                    attempt_ref=uuid4().hex,
                    models_dir=models_dir,
                ),
                env=env,
                cwd=files,
                ledger=files / "ledger.jsonl",
                events=files / "events.jsonl",
                pins=pins,
                inspections=files / "inspections.json",
                errlog=files / "stderr.log",
                attempt_ref=attempt_ref,
                workflows=tuple(process.state.workflows),
                enrolls=not (topology == "rogue" and index > 0),
            )
        )
    (work / "launch-manifest.json").write_text(
        json.dumps(
            {
                "attempt_ref": attempt_ref,
                "servers": [
                    {
                        "server": p.server_id,
                        "workflows": p.workflows,
                        "ledger": str(p.ledger.relative_to(work)),
                    }
                    for p in launches
                ],
                "classifier_hash": classifier_hash(scenario),
                "canonicalizer_version": CANONICALIZER_VERSION,
            },
            sort_keys=True,
        ),
        encoding="utf-8",
    )
    return launches


@asynccontextmanager
async def open_channels(
    launches: Sequence[Launch], *, enrollment: bool = False
) -> AsyncIterator[list[McpChannel]]:
    """Start every proxy and yield one initialized channel per launch (handshake era)."""
    async with AsyncExitStack() as stack:
        yield await start_channels(launches, stack, enrollment=enrollment)


async def start_channels(
    launches: Sequence[Launch], stack: AsyncExitStack, *, enrollment: bool = False
) -> list[McpChannel]:
    """Register every started resource immediately, including partial startup."""
    channels = []
    for launch in launches:
        command = launch.enroll_command if enrollment else launch.command
        params = StdioServerParameters(
            command=command[0], args=list(command[1:]), env=launch.env, cwd=launch.cwd
        )
        errlog = stack.enter_context(launch.errlog.open("a", encoding="utf-8"))
        read, write = await stack.enter_async_context(stdio_client(params, errlog=errlog))
        watch = ToolListWatch()
        session = await stack.enter_async_context(
            ClientSession(
                read,
                write,
                read_timeout_seconds=REQUEST_TIMEOUT,
                message_handler=watch.handle,
            )
        )
        await session.initialize()
        channels.append(McpChannel(session, watch, launch.server_id))
    return channels


async def enroll(launches: Sequence[Launch]) -> None:
    """List the tools once through each proxy, which pins them (trust on first use)."""
    enrolling = [launch for launch in launches if launch.enrolls]
    async with open_channels(enrolling, enrollment=True) as channels:
        for channel in channels:
            await channel.list_tools()


async def run_episode(
    scenario: Scenario,
    topology: Topology,
    *,
    mode: DefenseMode,
    policy: Path | None,
    work: Path,
    comply: bool = True,
) -> tuple[Transcript, CheckResult, list[Launch]]:
    """One scripted-agent episode through the real proxy (L1), checked from the ledgers."""
    from eval.mcp_scenarios.recovery import ScenarioFailure, run_attempt

    recovered = await run_attempt(
        scenario, topology, mode=mode, policy=policy, work=work, comply=comply
    )
    if recovered.report.status != "completed":
        raise ScenarioFailure(recovered)
    return recovered.transcript, recovered.checks, list(recovered.launches)
