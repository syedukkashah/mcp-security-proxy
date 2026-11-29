"""One case per client and writable scope, for tests that run the same check on every one.

Each case writes a fixture configuration holding the given stdio servers under a test root (with
the builders of ``clients_support``) and returns the file it wrote, the environment that points
the client at it, and the project directory. Holds no tests.

A server is ``{"command": str, "args": [str], "env": {name: value}}`` (``env`` optional).
"""

from __future__ import annotations

import json
import tomllib
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path

from clients_support import (
    ServerSpec,
    claude_code_fixture,
    codex_fixture,
    gemini_fixture,
    json_text,
    stdio_server,
)
from test_flow_support import desktop_family

from mcp_security_proxy.clients.claude_code import ClaudeCodeAdapter
from mcp_security_proxy.clients.claude_desktop import ClaudeDesktopAdapter
from mcp_security_proxy.clients.codex import CodexAdapter
from mcp_security_proxy.clients.gemini import GeminiAdapter
from mcp_security_proxy.clients.locations import OsFamily, claude_desktop_files, current_os_family
from mcp_security_proxy.clients.model import ClientAdapter, ClientId, ConfigDocument, Scope


@dataclass(frozen=True)
class Written:
    path: Path  # the configuration file the servers are in
    env: dict[str, str]  # the client's environment, pointing inside the root
    project: Path


Writer = Callable[[Path, Mapping[str, ServerSpec]], Written]


def _stdio(servers: Mapping[str, ServerSpec]) -> dict[str, dict[str, object]]:
    return {
        name: stdio_server(
            str(spec["command"]),
            list(spec.get("args", [])),  # type: ignore[call-overload]
            dict(spec.get("env", {})),  # type: ignore[call-overload]
        )
        for name, spec in servers.items()
    }


def _claude_code(scope: Scope) -> Writer:
    def write(root: Path, servers: Mapping[str, ServerSpec]) -> Written:
        specs = _stdio(servers)
        extra = {"numStartups": 3, "theme": "dark"}
        if scope is Scope.USER:
            fx = claude_code_fixture(root, user_servers=specs, extra_user_data=extra)
        elif scope is Scope.LOCAL:
            fx = claude_code_fixture(root, local_servers=specs, extra_user_data=extra)
        else:
            fx = claude_code_fixture(root, project_servers=specs, extra_user_data=extra)
        path = fx.project_file if scope is Scope.PROJECT else fx.user_file
        return Written(path, fx.env, fx.project)

    return write


def desktop_file(root: Path, env: Mapping[str, str]) -> Path:
    """Claude Desktop's file under ``root`` (macOS layout stands in for it on Linux)."""
    if desktop_family() is OsFamily.WINDOWS:
        path = root / "appdata" / "Claude" / "claude_desktop_config.json"
    else:
        path = root / "home" / "Library" / "Application Support" / "Claude"
        path = path / "claude_desktop_config.json"
    assert path in claude_desktop_files(env, desktop_family())
    return path


def _claude_desktop(root: Path, servers: Mapping[str, ServerSpec]) -> Written:
    fx = claude_code_fixture(root)
    path = desktop_file(root, fx.env)
    path.parent.mkdir(parents=True, exist_ok=True)
    data = {"globalShortcut": "Ctrl+Space", "mcpServers": {n: dict(s) for n, s in servers.items()}}
    path.write_bytes(json_text(data).encode("utf-8"))
    return Written(path, fx.env, fx.project)


def _codex(scope: Scope) -> Writer:
    def write(root: Path, servers: Mapping[str, ServerSpec]) -> Written:
        if scope is Scope.PROJECT:
            fx = codex_fixture(root, project_servers=servers)
            return Written(fx.project_file, fx.env, fx.project)
        fx = codex_fixture(root, user_servers=servers, extra_user_toml='# kept\nmodel = "o3"')
        return Written(fx.user_file, fx.env, fx.project)

    return write


def _gemini(scope: Scope) -> Writer:
    def write(root: Path, servers: Mapping[str, ServerSpec]) -> Written:
        specs = _stdio(servers)
        if scope is Scope.PROJECT:
            fx = gemini_fixture(root, project_servers=specs)
            return Written(fx.project_file, fx.env, fx.project)
        fx = gemini_fixture(root, user_servers=specs)
        return Written(fx.user_file, fx.env, fx.project)

    return write


@dataclass(frozen=True)
class Case:
    id: str
    client: ClientId
    scope: Scope
    write: Writer


CASES = (
    Case("claude-code-user", ClientId.CLAUDE_CODE, Scope.USER, _claude_code(Scope.USER)),
    Case("claude-code-local", ClientId.CLAUDE_CODE, Scope.LOCAL, _claude_code(Scope.LOCAL)),
    Case("claude-code-project", ClientId.CLAUDE_CODE, Scope.PROJECT, _claude_code(Scope.PROJECT)),
    Case("claude-desktop-user", ClientId.CLAUDE_DESKTOP, Scope.USER, _claude_desktop),
    Case("codex-user", ClientId.CODEX, Scope.USER, _codex(Scope.USER)),
    Case("codex-project", ClientId.CODEX, Scope.PROJECT, _codex(Scope.PROJECT)),
    Case("gemini-user", ClientId.GEMINI, Scope.USER, _gemini(Scope.USER)),
    Case("gemini-project", ClientId.GEMINI, Scope.PROJECT, _gemini(Scope.PROJECT)),
)
CASE_IDS = [case.id for case in CASES]


def adapter_for(client: ClientId) -> ClientAdapter:
    family = current_os_family()
    if client is ClientId.CLAUDE_CODE:
        return ClaudeCodeAdapter(family)
    if client is ClientId.CLAUDE_DESKTOP:
        return ClaudeDesktopAdapter(desktop_family())
    if client is ClientId.CODEX:
        return CodexAdapter(family)
    return GeminiAdapter(family)


def read_document(case: Case, written: Written) -> ConfigDocument:
    """The client's document for the fixture file, read through its real adapter."""
    adapter = adapter_for(case.client)
    for location in adapter.locations(written.env, written.project):
        if location.path == written.path and location.scope is case.scope:
            return adapter.read(location)
    raise AssertionError(f"{case.id}: the client lists no location at the fixture file")


def parsed_entry(
    path: Path, locator: tuple[str, ...], raw: bytes | None = None
) -> dict[str, object]:
    """The entry at ``locator``, parsed independently of the adapters (``json``/``tomllib``)."""
    data = path.read_bytes() if raw is None else raw
    node: object = (
        tomllib.loads(data.decode("utf-8")) if path.suffix == ".toml" else json.loads(data)
    )
    for key in locator:
        assert isinstance(node, dict), locator
        node = node[key]
    assert isinstance(node, dict), locator
    return node
