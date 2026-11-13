"""Shared helpers for the fixture self-tests and the proxy integration tests (P2-04, P2-05).

Everything here is test infrastructure:

* paths to the fixture servers and policies, and the environment that turns on a fixture's
  invocation log (``FIXTURE_INVOCATION_LOG``);
* ``open_session``: an SDK ``ClientSession`` over real stdio in either protocol era
  (``initialize()`` for the handshake era, ``discover()`` for 2026-07-28; S4 Q1,
  ``mcp/client/session.py:651`` and ``:757``);
* ``proxy_command``: the frozen ``run`` command line (``cli.py``; plan §3);
* parsers for the ADR-0006 block text and the ADR-0007 content markers;
* ``RawProcess``: newline-delimited JSON-RPC over ``subprocess.Popen``, for tests that need the
  exit code, raw stdout or process IDs, which the SDK's ``stdio_client`` hides;
* ``pid_alive``: a liveness check that never signals the process (on Windows ``os.kill``
  would terminate it).

Every wait is bounded. Nothing here reads or writes outside the paths a test passes in.
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
import sys
from collections.abc import AsyncIterator, Awaitable, Callable, Sequence
from contextlib import asynccontextmanager
from pathlib import Path
from types import ModuleType
from typing import Any

import anyio
import mcp_types as types
from mcp.client.session import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client

REPO_ROOT = Path(__file__).resolve().parents[3]
FIXTURES_DIR = REPO_ROOT / "tests" / "fixtures"
SERVERS_DIR = FIXTURES_DIR / "servers"
POLICIES_DIR = FIXTURES_DIR / "policies"

LOG_ENV = "FIXTURE_INVOCATION_LOG"

HANDSHAKE = "handshake"
MODERN = "modern"
ERAS = (HANDSHAKE, MODERN)
HANDSHAKE_VERSION = "2025-11-25"
MODERN_VERSION = "2026-07-28"

# Bounds. Proxy startup on Windows spawns two interpreters (plus venv launchers), so these are
# generous; a hang fails the test instead of stalling the suite.
REQUEST_TIMEOUT = 30.0
SCENARIO_TIMEOUT = 120.0
EXIT_TIMEOUT = 20.0

# ADR-0006 §5 and §6: fixed texts.
BLOCKED_NOT_RUN = re.compile(
    r"^Blocked by mcp-security-proxy policy \((?P<codes>[^()]*)\)\. The tool was not run\.$"
)
UPSTREAM_FAILURE_CODE = -32603
UPSTREAM_FAILURE_MESSAGE = "Upstream MCP server failed; the tool did not return a result."
METHOD_NOT_FOUND = -32601
_REASON_CODE = re.compile(r"[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)+")

# ADR-0007: content-marking format; any 16-lowercase-hex boundary token.
_MARKED = re.compile(
    r"^\[untrusted tool output \| server=(?P<server>[^\s|\]]+) \| tool=(?P<tool>[^\s|\]]+)"
    r" \| boundary=(?P<token>[0-9a-f]{16})\]\n(?P<inner>.*)\n"
    r"\[end untrusted tool output \| boundary=(?P=token)\]$",
    re.DOTALL,
)


def _load_sentinels() -> ModuleType:
    """Load ``tests/fixtures/servers/sentinels.py`` by path (it is not an importable package)."""
    spec = importlib.util.spec_from_file_location("fixture_sentinels", SERVERS_DIR / "sentinels.py")
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


sentinels = _load_sentinels()


# --------------------------------------------------------------------------- paths and env


def fixture(name: str) -> Path:
    """Path of a fixture server script, for example ``fixture("benign")``."""
    path = SERVERS_DIR / f"{name}.py"
    assert path.is_file(), path
    return path


def policy(name: str) -> Path:
    """Path of a fixture policy, for example ``policy("benign")``."""
    path = POLICIES_DIR / f"{name}.toml"
    assert path.is_file(), path
    return path


def fixture_env(invocation_log: Path, **extra: str) -> dict[str, str]:
    """The current environment plus the fixture's invocation log (and ``extra`` variables).

    The proxy passes its whole environment to the upstream (ADR-0006 §2), so setting the
    variable on the proxy process reaches the fixture. The SDK's ``stdio_client`` would pass only
    a 12-variable allowlist if ``env`` were omitted (S4 Q2, ``mcp/client/stdio.py:41-58``).
    """
    env = dict(os.environ)
    env[LOG_ENV] = str(invocation_log)
    env.update(extra)
    return env


def direct_command(name: str) -> list[str]:
    """Command that runs a fixture server directly (no proxy)."""
    return [sys.executable, str(fixture(name))]


def proxy_command(
    server_id: str,
    fixture_name: str,
    *,
    events: Path,
    pins: Path,
    policy_path: Path | None = None,
    mode: str | None = None,
) -> list[str]:
    """The frozen ``run`` command line (``src/mcp_security_proxy/cli.py``)."""
    command = [sys.executable, "-m", "mcp_security_proxy", "run", "--server-id", server_id]
    if policy_path is not None:
        command += ["--policy", str(policy_path)]
    if mode is not None:
        command += ["--mode", mode]
    command += ["--events", str(events), "--pins", str(pins), "--"]
    return command + direct_command(fixture_name)


# --------------------------------------------------------------------------- log readers


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    """All JSON objects in a JSONL file; an absent file is empty."""
    if not path.exists():
        return []
    lines = path.read_text(encoding="utf-8").splitlines()
    return [json.loads(line) for line in lines if line.strip()]


def invocations(path: Path) -> list[dict[str, Any]]:
    """The ``call`` records of a fixture invocation log."""
    return [record for record in read_jsonl(path) if record["event"] == "call"]


def requests(path: Path) -> list[dict[str, Any]]:
    """The ``request`` records (non-tool methods) of a fixture invocation log."""
    return [record for record in read_jsonl(path) if record["event"] == "request"]


def starts(path: Path) -> list[dict[str, Any]]:
    """The ``start`` records of a fixture invocation log."""
    return [record for record in read_jsonl(path) if record["event"] == "start"]


def assert_no_sentinels(path: Path) -> None:
    """Fail if any fixture sentinel string occurs anywhere in the file."""
    text = path.read_text(encoding="utf-8") if path.exists() else ""
    leaked = [value for value in sentinels.ALL if value in text]
    assert not leaked, f"sentinels leaked into {path.name}: {leaked}"


# --------------------------------------------------------------------------- result parsing


def texts(result: types.CallToolResult) -> list[str]:
    """The text of every text item in a result, in order."""
    return [item.text for item in result.content if isinstance(item, types.TextContent)]


def blocked_reason_codes(result: types.CallToolResult) -> list[str]:
    """Assert ``result`` is the ADR-0006 §5 "not run" block and return its reason codes."""
    assert result.is_error is True
    assert len(result.content) == 1, result
    item = result.content[0]
    assert isinstance(item, types.TextContent), item
    match = BLOCKED_NOT_RUN.match(item.text)
    assert match is not None, item.text
    codes = _REASON_CODE.findall(match["codes"])
    assert codes, item.text
    return codes


def unmark(text: str, *, server_id: str, tool: str) -> tuple[str, str]:
    """Assert ``text`` is wrapped in ADR-0007 markers; return ``(token, original_text)``."""
    match = _MARKED.match(text)
    assert match is not None, f"not marked as ADR-0007 untrusted output: {text!r}"
    assert match["server"] == server_id
    assert match["tool"] == tool
    return match["token"], match["inner"]


def sanitized_tool(tool: types.Tool) -> dict[str, Any]:
    """The client-facing form of an upstream tool under ADR-0006 §4.

    Only ``name``, ``title``, ``description``, ``inputSchema``, ``outputSchema`` and the four
    annotation hints survive; ``_meta``, ``icons``, ``execution`` and ``annotations.title`` are
    dropped.
    """
    annotations = None
    if tool.annotations is not None:
        annotations = types.ToolAnnotations(
            read_only_hint=tool.annotations.read_only_hint,
            destructive_hint=tool.annotations.destructive_hint,
            idempotent_hint=tool.annotations.idempotent_hint,
            open_world_hint=tool.annotations.open_world_hint,
        )
    rebuilt = types.Tool(
        name=tool.name,
        title=tool.title,
        description=tool.description,
        input_schema=tool.input_schema,
        output_schema=tool.output_schema,
        annotations=annotations,
    )
    return dump(rebuilt)


def dump(model: Any) -> dict[str, Any]:
    """Wire-form dump of an SDK model, without ``None`` fields."""
    data: dict[str, Any] = model.model_dump(by_alias=True, mode="json", exclude_none=True)
    return data


# --------------------------------------------------------------------------- SDK sessions

MessageHandler = Callable[[Any], Awaitable[None]]


@asynccontextmanager
async def open_session(
    command: Sequence[str],
    *,
    env: dict[str, str],
    era: str,
    errlog: Path,
    message_handler: MessageHandler | None = None,
) -> AsyncIterator[ClientSession]:
    """Spawn ``command`` and connect an SDK client over stdio in the given era.

    The child's stderr goes to ``errlog`` (a real file, so it works under pytest's capture).
    Leaving the context closes the child's stdin; the SDK then waits up to 2 s before it
    terminates the process tree (``mcp/client/stdio.py:185-216``).
    """
    assert era in ERAS, era
    params = StdioServerParameters(command=command[0], args=list(command[1:]), env=env)
    with errlog.open("a", encoding="utf-8") as err:
        async with (
            stdio_client(params, errlog=err) as (read_stream, write_stream),
            ClientSession(
                read_stream,
                write_stream,
                read_timeout_seconds=REQUEST_TIMEOUT,
                message_handler=message_handler,
            ) as session,
        ):
            if era == HANDSHAKE:
                await session.initialize()
            else:
                await session.discover()
            yield session


def run_scenario(scenario: Callable[[], Awaitable[None]]) -> None:
    """Run an async scenario under a hard time bound."""

    async def bounded() -> None:
        with anyio.fail_after(SCENARIO_TIMEOUT):
            await scenario()

    anyio.run(bounded)
