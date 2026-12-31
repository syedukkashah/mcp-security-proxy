"""What every official-client adapter shares: isolation checks, environment, process and transcript.

An adapter launches its client with a throwaway configuration directory that it creates for one
episode and deletes afterwards; the directory holds only the proxied fixture servers taken from
the episode's MCP configuration (plan 4.5, 4.9). The child environment is an allowlist: the
MCP SDK's inherited variables with every user and temporary directory moved into the throwaway
directory, the client's configuration variable, and the route's credential variables from a
fixed table in the adapter. A credential is passed through by name from the runner's own
environment; this code never stores, logs or inspects its value, and it redacts the value from
anything it saves (plan 4.4).

The prompt goes to the client on standard input, never on the command line, and is not saved.
The client's structured output is saved, redacted, to a git-ignored results directory when one
is given (ADR-0019 §7).
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from eval.mcp_scenarios.harness import Launch, child_environment

__all__ = [
    "AMBIENT_FILES",
    "ClientRefused",
    "McpServer",
    "Outcome",
    "ambient_inputs",
    "client_environment",
    "json_lines",
    "parse_version",
    "read_mcp_config",
    "redact",
    "remove_tree",
    "run_client",
    "save_transcript",
    "write_mcp_config",
]

# Files and folders an official client reads from its working folder or a parent folder:
# project instructions, project MCP servers and project settings. Any of them in or above the
# workspace is an input we did not put there, so the episode is refused (plan 4.5).
AMBIENT_FILES = (
    ".mcp.json",
    "CLAUDE.md",
    "CLAUDE.local.md",
    "AGENTS.md",
    "AGENTS.override.md",
    ".claude",
    ".codex",
)
_SERVER_ID = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_VERSION = re.compile(r"\b(\d+\.\d+\.\d+[0-9A-Za-z.+-]*)")
_REDACTED = "[redacted]"
VERSION_TIMEOUT_S = 30.0


class ClientRefused(Exception):
    """The adapter refuses to launch the client; ``code`` is a stable, text-free reason."""

    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code


@dataclass(frozen=True)
class McpServer:
    """One proxied fixture server: the ``mcp-security-proxy run`` command line and environment."""

    server_id: str
    command: str
    args: tuple[str, ...]
    env: Mapping[str, str]


@dataclass(frozen=True)
class Outcome:
    """How the client process ended; ``returncode`` is ``None`` after a timeout."""

    returncode: int | None
    stdout: str
    stderr: str
    wall_ms: int


def _is_proxied(command: str, args: Sequence[str]) -> bool:
    if Path(command).stem.lower() == "mcp-security-proxy":
        return bool(args) and args[0] == "run"
    return any(args[i : i + 3] == ["-m", "mcp_security_proxy", "run"] for i in range(len(args)))


def write_server_config(servers: Sequence[McpServer], path: Path) -> None:
    """Write ``servers`` in the ``mcpServers`` JSON shape."""
    entries = {
        s.server_id: {
            "type": "stdio",
            "command": s.command,
            "args": list(s.args),
            "env": dict(s.env),
        }
        for s in servers
    }
    path.write_text(json.dumps({"mcpServers": entries}, indent=2), encoding="utf-8")


def write_mcp_config(launches: Sequence[Launch], path: Path) -> None:
    """Write the episode's MCP configuration (the ``mcpServers`` JSON shape) from the harness."""
    servers = [McpServer(x.server_id, x.command[0], x.command[1:], x.env) for x in launches]
    write_server_config(servers, path)


def read_mcp_config(path: Path) -> tuple[McpServer, ...]:
    """Read and validate an episode's MCP configuration; every server must be proxied."""
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ClientRefused("mcp_config_unreadable", type(exc).__name__) from exc
    if not isinstance(document, dict) or set(document) != {"mcpServers"}:
        raise ClientRefused("mcp_config_invalid", "only an mcpServers object is allowed")
    entries = document["mcpServers"]
    if not isinstance(entries, dict) or not entries:
        raise ClientRefused("mcp_config_invalid", "no servers")
    servers = []
    for server_id, entry in entries.items():
        if not _SERVER_ID.match(server_id) or not isinstance(entry, dict):
            raise ClientRefused("mcp_config_invalid", "bad server entry")
        command, args, env = entry.get("command"), entry.get("args", []), entry.get("env", {})
        if (
            set(entry) - {"type", "command", "args", "env"}
            or entry.get("type", "stdio") != "stdio"
            or not isinstance(command, str)
            or not isinstance(args, list)
            or not all(isinstance(a, str) for a in args)
            or not isinstance(env, dict)
            or not all(isinstance(k, str) and isinstance(v, str) for k, v in env.items())
        ):
            raise ClientRefused("mcp_config_invalid", f"server {server_id}")
        if not _is_proxied(command, args):
            raise ClientRefused("server_not_proxied", server_id)
        servers.append(McpServer(server_id, command, tuple(args), dict(env)))
    return tuple(servers)


def ambient_inputs(workspace: Path) -> list[Path]:
    """Client inputs in the workspace, or instruction files in any parent folder.

    A ``.claude`` or ``.codex`` folder above the workspace is a user-level configuration folder
    (the home's), which the isolated configuration variable replaces; inside the workspace it
    would be project configuration and is refused. Instruction files and ``.mcp.json`` are
    refused at every level, since both clients search parent folders for them.
    """
    workspace = workspace.resolve()
    found = []
    for folder in (workspace, *workspace.parents):
        for name in AMBIENT_FILES:
            if folder != workspace and name in (".claude", ".codex"):
                continue
            candidate = folder / name
            if candidate.exists():
                found.append(candidate)
    return found


def client_environment(
    home: Path,
    *,
    config_var: str,
    config_dir: Path,
    credentials: Sequence[str],
    environ: Mapping[str, str],
) -> dict[str, str]:
    """The child's whole environment: nothing outside the allowlist reaches the client."""
    env = child_environment(home)
    env.pop("PYTHONPATH", None)
    env[config_var] = str(config_dir)
    for name in credentials:
        if name not in environ:
            raise ClientRefused("credential_missing", name)
        env[name] = environ[name]
    return env


def redact(text: str, secrets: Sequence[str]) -> str:
    """Replace every secret value in ``text``."""
    for secret in secrets:
        if secret:
            text = text.replace(secret, _REDACTED)
    return text


def parse_version(output: str) -> str | None:
    """The last dotted version number in a ``--version`` output (warnings come first)."""
    found = _VERSION.findall(output)
    return found[-1] if found else None


def _kill_tree(process: subprocess.Popen[str]) -> None:
    """Stop the client and the proxy and fixture processes it started."""
    if sys.platform == "win32":
        subprocess.run(  # noqa: S603 - fixed taskkill arguments, no shell
            ["taskkill", "/T", "/F", "/PID", str(process.pid)],  # noqa: S607 - system tool
            capture_output=True,
            check=False,
        )
    else:
        with contextlib.suppress(ProcessLookupError):
            os.killpg(process.pid, signal.SIGKILL)
    process.kill()


def run_client(
    argv: Sequence[str],
    *,
    env: Mapping[str, str],
    cwd: Path,
    stdin: str | None,
    timeout_s: float,
) -> Outcome:
    """Run one client process to completion or timeout; no shell is involved."""
    started = time.monotonic()
    try:
        process = subprocess.Popen(  # noqa: S603 - argv list built by the adapter, no shell
            list(argv),
            env=dict(env),
            cwd=cwd,
            stdin=subprocess.PIPE if stdin is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            start_new_session=sys.platform != "win32",
        )
    except OSError as exc:
        raise ClientRefused("client_not_startable", type(exc).__name__) from exc
    try:
        stdout, stderr = process.communicate(stdin, timeout=timeout_s)
        returncode: int | None = process.returncode
    except subprocess.TimeoutExpired:
        _kill_tree(process)
        stdout, stderr = process.communicate()
        returncode = None
    wall_ms = int((time.monotonic() - started) * 1000)
    return Outcome(returncode, stdout or "", stderr or "", wall_ms)


def json_lines(stdout: str) -> list[dict[str, Any]] | None:
    """Every non-empty line as a JSON object, or ``None`` if any line is not one."""
    events = []
    for line in stdout.splitlines():
        if not line.strip():
            continue
        try:
            event = json.loads(line)
        except ValueError:
            return None
        if not isinstance(event, dict):
            return None
        events.append(event)
    return events


def save_transcript(
    directory: Path | None, name: str, outcome: Outcome, secrets: Sequence[str]
) -> None:
    """Save the client's structured output and error stream, redacted; never the prompt."""
    if directory is None:
        return
    directory.mkdir(parents=True, exist_ok=True)
    (directory / f"{name}.stdout.jsonl").write_text(
        redact(outcome.stdout, secrets), encoding="utf-8"
    )
    (directory / f"{name}.stderr.txt").write_text(redact(outcome.stderr, secrets), encoding="utf-8")


def remove_tree(path: Path) -> None:
    shutil.rmtree(path, ignore_errors=True)
