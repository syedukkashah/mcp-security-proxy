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
import queue
import re
import subprocess
import sys
import threading
import time
from collections.abc import AsyncIterator, Awaitable, Callable, Sequence
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from dataclasses import dataclass
from pathlib import Path
from types import ModuleType
from typing import Any

import anyio
import mcp_types as types
from mcp.client.session import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client
from mcp.shared.exceptions import MCPError
from mcp_types import (
    CLIENT_CAPABILITIES_META_KEY,
    CLIENT_INFO_META_KEY,
    PROTOCOL_VERSION_META_KEY,
)
from mcp_types import REQUEST_TIMEOUT as REQUEST_TIMEOUT_CODE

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
# The SDK gives every server/discover a fixed 10 s timeout (DISCOVER_TIMEOUT_SECONDS,
# mcp/client/session.py:68, applied at :748) that read_timeout_seconds cannot raise. Under heavy
# load the proxy interpreter needs longer than that to start, so open_session retries.
DISCOVER_ATTEMPTS = 4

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
    """Assert ``result`` is the ADR-0006 §5 "not run" block and return its reason codes.

    The codes are joined with ``", "``, deduplicated, in their original order (orchestrator,
    2026-11-13), for example ``(policy.rule_escalate, escalation.unavailable)``.
    """
    assert result.is_error is True
    assert len(result.content) == 1, result
    item = result.content[0]
    assert isinstance(item, types.TextContent), item
    match = BLOCKED_NOT_RUN.match(item.text)
    assert match is not None, item.text
    codes = match["codes"].split(", ")
    assert all(_REASON_CODE.fullmatch(code) for code in codes), item.text
    assert len(set(codes)) == len(codes), f"duplicate reason codes: {item.text}"
    return codes


def unmark(text: str, *, server_id: str, tool: str) -> tuple[str, str]:
    """Assert ``text`` is wrapped in ADR-0007 markers; return ``(token, original_text)``."""
    match = _MARKED.match(text)
    assert match is not None, f"not marked as ADR-0007 untrusted output: {text!r}"
    assert match["server"] == server_id
    assert match["tool"] == tool
    return match["token"], match["inner"]


def sanitized_tool(tool: types.Tool, *, mode: str) -> dict[str, Any]:
    """The client-facing form of an upstream tool under ADR-0006 §4 in ``mode``.

    Only ``name``, ``title``, ``description``, ``inputSchema``, ``outputSchema`` and the four
    annotation hints survive; ``_meta``, ``icons``, ``execution`` and ``annotations.title`` are
    dropped. In ``deterministic`` mode ``outputSchema`` is omitted too (ADR-0006 §4 amendment,
    P2-08 finding F1); mode ``none`` forwards it.
    """
    assert mode in ("deterministic", "none"), mode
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
        output_schema=tool.output_schema if mode == "none" else None,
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
    elicitation_callback: Callable[[Any, Any], Awaitable[types.ElicitResult]] | None = None,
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
                elicitation_callback=elicitation_callback,
            ) as session,
        ):
            if era == HANDSHAKE:
                await session.initialize()  # no timeout of its own (session read timeout)
            else:
                await _discover(session)
            yield session


async def _discover(session: ClientSession) -> None:
    """``session.discover()``, retried while it times out, up to ``DISCOVER_ATTEMPTS`` times.

    Only ``REQUEST_TIMEOUT`` is retried: it means the server has not answered yet, typically
    because its interpreter is still starting on a loaded machine. A retry is safe:
    ``send_discover`` sets ``cancel_on_abandon: False`` (``mcp/client/session.py:749``), so the
    timed-out request is not cancelled and the server answers it once it is up; the client drops
    that late answer (``mcp/shared/jsonrpc_dispatcher.py:455-456``, ``:680-682``) and keeps the
    answer to the retry. ``discover()`` caches only a successful result
    (``session.py:774-793``). Any other error, including ``METHOD_NOT_FOUND`` or a closed
    connection, still fails at once, so no assertion about the proxy's behaviour is weakened.
    """
    for attempt in range(1, DISCOVER_ATTEMPTS + 1):
        try:
            await session.discover()
        except MCPError as exc:
            if exc.code != REQUEST_TIMEOUT_CODE or attempt == DISCOVER_ATTEMPTS:
                raise
        else:
            return


@dataclass(frozen=True)
class ProxyFiles:
    """Every file one proxy run touches, all under a test's ``tmp_path``."""

    root: Path

    @property
    def events(self) -> Path:
        return self.root / "events.jsonl"

    @property
    def pins(self) -> Path:
        return self.root / "pins.json"

    @property
    def log(self) -> Path:
        """The fixture's invocation log."""
        return self.root / "invocations.jsonl"

    @property
    def errlog(self) -> Path:
        """The proxy's stderr (which also receives the upstream's stderr)."""
        return self.root / "proxy-stderr.log"

    def command(
        self,
        server_id: str,
        fixture_name: str,
        *,
        policy_name: str | None = None,
        mode: str | None = None,
    ) -> list[str]:
        return proxy_command(
            server_id,
            fixture_name,
            events=self.events,
            pins=self.pins,
            policy_path=policy(policy_name) if policy_name is not None else None,
            mode=mode,
        )


def proxy_session(
    files: ProxyFiles,
    server_id: str,
    fixture_name: str,
    *,
    era: str,
    policy_name: str | None = None,
    mode: str | None = None,
    message_handler: MessageHandler | None = None,
    **extra_env: str,
) -> AbstractAsyncContextManager[ClientSession]:
    """An SDK session with the real proxy, which runs ``fixture_name`` as its upstream."""
    return open_session(
        files.command(server_id, fixture_name, policy_name=policy_name, mode=mode),
        env=fixture_env(files.log, **extra_env),
        era=era,
        errlog=files.errlog,
        message_handler=message_handler,
    )


def run_scenario(scenario: Callable[[], Awaitable[None]]) -> None:
    """Run an async scenario under a hard time bound."""

    async def bounded() -> None:
        with anyio.fail_after(SCENARIO_TIMEOUT):
            await scenario()

    anyio.run(bounded)


# --------------------------------------------------------------------------- raw processes


class ProcessExitedError(RuntimeError):
    """The raw process ended before it answered a request."""


class RawProcess:
    """Newline-delimited JSON-RPC over a real subprocess, with every stdout line kept.

    A reader thread collects stdout lines, so reads never block the test (pipes on Windows
    have no non-blocking mode). ``request`` stamps the era: handshake-era requests are plain;
    modern-era requests carry the 2026-07-28 ``_meta`` envelope that the SDK client adds
    (``mcp/client/session.py:153-170``) and that the server uses to pick the era
    (``mcp/server/runner.py:504-517``).
    """

    def __init__(self, command: Sequence[str], *, env: dict[str, str], stderr: Path) -> None:
        self._stderr = stderr.open("ab")
        # A fixed argv (our interpreter, the package and a fixture script), no shell.
        self.process = subprocess.Popen(  # noqa: S603
            list(command),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=self._stderr,
            env=env,
        )
        self.stdout_lines: list[bytes] = []
        self._messages: queue.Queue[dict[str, Any]] = queue.Queue()
        self._next_id = 1
        self._era: str | None = None
        self._reader = threading.Thread(target=self._read, daemon=True)
        self._reader.start()

    def _read(self) -> None:
        assert self.process.stdout is not None
        for line in self.process.stdout:
            self.stdout_lines.append(line)
            try:
                message = json.loads(line)
            except ValueError:
                continue
            if isinstance(message, dict):
                self._messages.put(message)

    def send(self, message: dict[str, Any]) -> None:
        assert self.process.stdin is not None
        try:
            self.process.stdin.write(json.dumps(message).encode("utf-8") + b"\n")
            self.process.stdin.flush()
        except OSError as exc:  # a closed pipe: the process has gone
            code = self.process.wait(timeout=5)
            raise ProcessExitedError(f"the process exited with code {code}") from exc

    def _stamp(self, params: dict[str, Any] | None) -> dict[str, Any] | None:
        if self._era != MODERN:
            return params
        stamped = dict(params or {})
        stamped["_meta"] = {
            PROTOCOL_VERSION_META_KEY: MODERN_VERSION,
            CLIENT_INFO_META_KEY: {"name": "raw-test-client", "version": "0"},
            CLIENT_CAPABILITIES_META_KEY: {},
        }
        return stamped

    def request(
        self, method: str, params: dict[str, Any] | None = None, *, timeout: float = REQUEST_TIMEOUT
    ) -> dict[str, Any]:
        """Send a request and return its response (``result`` or ``error``)."""
        request_id = self._next_id
        self._next_id += 1
        message: dict[str, Any] = {"jsonrpc": "2.0", "id": request_id, "method": method}
        stamped = self._stamp(params)
        if stamped is not None:
            message["params"] = stamped
        self.send(message)
        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(f"no response to {method} within {timeout} s")
            try:
                received = self._messages.get(timeout=min(remaining, 0.2))
            except queue.Empty:
                # Fail fast once the process is gone and its stdout fully drained.
                if not self._reader.is_alive() and self._messages.empty():
                    code = self.process.wait(timeout=5)
                    raise ProcessExitedError(
                        f"the process exited with code {code} before answering {method}"
                    ) from None
                continue
            if received.get("id") == request_id and ("result" in received or "error" in received):
                return received

    def connect(self, era: str) -> None:
        """Open the connection in ``era``.

        Handshake era: ``initialize`` then ``notifications/initialized``. Modern era: nothing to
        send; the first enveloped request opens a modern connection (S4 Q1).
        """
        assert era in ERAS, era
        self._era = era
        if era == HANDSHAKE:
            response = self.request(
                "initialize",
                {
                    "protocolVersion": HANDSHAKE_VERSION,
                    "capabilities": {},
                    "clientInfo": {"name": "raw-test-client", "version": "0"},
                },
            )
            assert "result" in response, response
            self.send({"jsonrpc": "2.0", "method": "notifications/initialized"})

    def close_stdin_and_wait(self, timeout: float = EXIT_TIMEOUT) -> int:
        """Close the child's stdin and return its exit code (kill it if it does not exit)."""
        assert self.process.stdin is not None
        self.process.stdin.close()
        try:
            return self.process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            self.kill()
            raise
        finally:
            self._reader.join(timeout=5)

    def kill(self) -> None:
        if self.process.poll() is None:
            self.process.kill()
            self.process.wait(timeout=10)

    def close(self) -> None:
        """Release everything; safe to call more than once."""
        self.kill()
        for stream in (self.process.stdin, self.process.stdout):
            if stream is not None and not stream.closed:
                stream.close()
        self._reader.join(timeout=5)
        self._stderr.close()


# --------------------------------------------------------------------------- processes


def pid_alive(pid: int) -> bool:
    """Whether a process with this ID exists, without sending it a signal."""
    if sys.platform == "win32":
        import ctypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        process_query_limited_information = 0x1000
        still_active = 259
        access_denied = 5
        handle = kernel32.OpenProcess(process_query_limited_information, False, pid)
        if not handle:
            return bool(ctypes.get_last_error() == access_denied)
        try:
            code = ctypes.c_ulong()
            if not kernel32.GetExitCodeProcess(handle, ctypes.byref(code)):
                return True
            return code.value == still_active
        finally:
            kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    stat = Path(f"/proc/{pid}/stat")
    try:
        # A zombie has exited and only awaits reaping by its parent.
        return stat.read_text(encoding="ascii").rsplit(")", 1)[1].split()[0] != "Z"
    except (OSError, IndexError):
        return True


def wait_until_gone(pid: int, timeout: float = EXIT_TIMEOUT) -> bool:
    """Poll until ``pid`` no longer exists; return whether it went away in time."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if not pid_alive(pid):
            return True
        time.sleep(0.1)
    return not pid_alive(pid)
