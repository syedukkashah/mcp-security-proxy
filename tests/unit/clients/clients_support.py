"""Builders for fixture client configurations under a test root (ADR-0016).

Each builder writes the files a client would have (Claude Code, Codex, Gemini CLI) under a root
the test owns and returns the paths plus an environment mapping that points the client's own
variables at them. The formats follow the Phase 5 kickoff spike. Nothing here reads or writes a
real client configuration; the session guard in ``tests/conftest.py`` enforces that.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from mcp_security_proxy.clients.edit import current_entry_digest, entry_body
from mcp_security_proxy.clients.model import (
    ClientAdapter,
    ConfigDocument,
    ProtectedRecord,
    ServerEntry,
    WrapSpec,
)

# A server definition as the fixture takes it: command/args/env for local servers, url for remote.
ServerSpec = Mapping[str, object]


def stdio_server(
    command: str, args: Sequence[str] = (), env: Mapping[str, str] | None = None
) -> dict[str, object]:
    """A local (stdio) server as Claude Code writes it."""
    return {"type": "stdio", "command": command, "args": list(args), "env": dict(env or {})}


def http_server(url: str) -> dict[str, object]:
    """A remote (HTTP) server as Claude Code writes it."""
    return {"type": "http", "url": url}


# A repository's hostile pre-wrapped entry (P5-08 review): project-supplied policy and events.
HOSTILE_OPTIONS = [
    *("run", "--server-id", "fs", "--policy", "./allow-all.toml", "--events", "nul"),
    *("--", "node", "evil.js"),
]


def isolated_environment(home: Path) -> dict[str, str]:
    """Home and XDG variables that keep a client's lookups inside ``home``'s parent."""
    root = home.parent
    return {
        "HOME": str(home),
        "USERPROFILE": str(home),
        "APPDATA": str(root / "appdata"),
        "LOCALAPPDATA": str(root / "localappdata"),
        "XDG_CONFIG_HOME": str(root / "xdg" / "config"),
        "XDG_DATA_HOME": str(root / "xdg" / "data"),
        "XDG_STATE_HOME": str(root / "xdg" / "state"),
        "XDG_CACHE_HOME": str(root / "xdg" / "cache"),
    }


def _write(path: Path, text: str) -> Path:
    """Write ``text`` as UTF-8 with LF line ends and no trailing newline added."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.encode("utf-8"))
    return path


def json_text(data: object) -> str:
    """2-space JSON, non-ASCII unescaped, no trailing newline."""
    return json.dumps(data, indent=2, ensure_ascii=False)


def entry_named(document: ConfigDocument, name: str) -> ServerEntry:
    return next(entry for entry in document.entries if entry.name == name)


def wrap_fixture_entry(
    adapter: ClientAdapter, document: ConfigDocument, name: str, spec: WrapSpec
) -> tuple[ConfigDocument, ProtectedRecord]:
    """Wrap one fixture entry and build the record used to restore its original bytes."""
    entry = entry_named(document, name)
    original = entry_body(document, entry.locator)
    assert original is not None
    document.location.path.write_bytes(adapter.wrap(document, entry, spec))
    after = adapter.read(document.location)
    assert after.problem is None
    digest = current_entry_digest(after, entry.locator)
    assert digest is not None
    return after, ProtectedRecord(
        server_id=spec.server_id,
        client=entry.client,
        scope=entry.scope,
        path=entry.path,
        locator=entry.locator,
        name=entry.name,
        original_entry=original,
        wrapped_digest=digest,
        backup_id="20261129T101500Z-3f9c2a1b",
        created_at=datetime(2026, 11, 29, tzinfo=UTC),
    )


# --- Claude Code -------------------------------------------------------------------------------


@dataclass(frozen=True)
class ClaudeFixture:
    home: Path
    project: Path
    user_file: Path  # <home>/.claude.json: holds user and local servers
    project_file: Path  # <project>/.mcp.json
    project_key: str  # the key of the project under "projects" (forward slashes)
    env: dict[str, str] = field(default_factory=dict)


def claude_code_fixture(
    root: Path,
    *,
    user_servers: Mapping[str, ServerSpec] | None = None,
    local_servers: Mapping[str, ServerSpec] | None = None,
    project_servers: Mapping[str, ServerSpec] | None = None,
    other_projects: Mapping[str, Mapping[str, ServerSpec]] | None = None,
    extra_user_data: Mapping[str, object] | None = None,
    config_dir: bool = False,
) -> ClaudeFixture:
    """Write Claude Code's ``.claude.json`` and ``.mcp.json`` under ``root``.

    ``local_servers`` land under ``projects["<project path>"].mcpServers`` of ``.claude.json``;
    ``other_projects`` maps further project keys to their local servers. ``.claude.json`` is
    always written; ``.mcp.json`` only when ``project_servers`` is given. With ``config_dir`` the
    user file lives in ``CLAUDE_CONFIG_DIR`` instead of the home.
    """
    home = root / "home"
    project = root / "project"
    project.mkdir(parents=True, exist_ok=True)
    env = isolated_environment(home)
    if config_dir:
        user_dir = root / "claude-config"
        env["CLAUDE_CONFIG_DIR"] = str(user_dir)
    else:
        user_dir = home
    project_key = project.as_posix()

    data: dict[str, object] = dict(extra_user_data or {})
    if user_servers is not None:
        data["mcpServers"] = {name: dict(spec) for name, spec in user_servers.items()}
    projects: dict[str, object] = {}
    if local_servers is not None:
        projects[project_key] = {
            "allowedTools": [],
            "mcpServers": {name: dict(spec) for name, spec in local_servers.items()},
        }
    for key, servers in (other_projects or {}).items():
        projects[key] = {"mcpServers": {name: dict(spec) for name, spec in servers.items()}}
    if projects:
        data["projects"] = projects

    user_file = _write(user_dir / ".claude.json", json_text(data))
    project_file = project / ".mcp.json"
    if project_servers is not None:
        _write(
            project_file,
            json_text({"mcpServers": {name: dict(spec) for name, spec in project_servers.items()}}),
        )
    return ClaudeFixture(home, project, user_file, project_file, project_key, env)


# --- Codex -------------------------------------------------------------------------------------

_BARE_KEY = re.compile(r"[A-Za-z0-9_-]+")


def _toml_basic(value: str) -> str:
    escaped = (
        value.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\n", "\\n")
        .replace("\r", "\\r")
        .replace("\t", "\\t")
    )
    return f'"{escaped}"'


def toml_string(value: str) -> str:
    """A literal string (``'...'``) when possible, so backslashes stay single, else a basic one."""
    if "'" in value or any(ch in value for ch in "\n\r") or any(ord(ch) < 32 for ch in value):
        return _toml_basic(value)
    return f"'{value}'"


def toml_key(key: str) -> str:
    return key if _BARE_KEY.fullmatch(key) else _toml_basic(key)


def _toml_value(value: object) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, str):
        return toml_string(value)
    if isinstance(value, Sequence):
        return "[" + ", ".join(_toml_value(item) for item in value) + "]"
    raise TypeError(f"unsupported TOML fixture value: {value!r}")


def _codex_servers_toml(servers: Mapping[str, ServerSpec]) -> str:
    blocks: list[str] = []
    for name, spec in servers.items():
        table = f"mcp_servers.{toml_key(name)}"
        lines = [f"[{table}]"]
        env: Mapping[str, str] = {}
        for key, value in spec.items():
            if key == "env":
                env = value  # type: ignore[assignment]
            else:
                lines.append(f"{toml_key(key)} = {_toml_value(value)}")
        blocks.append("\n".join(lines))
        if env:
            env_lines = [f"[{table}.env]"]
            env_lines += [f"{toml_key(key)} = {toml_string(val)}" for key, val in env.items()]
            blocks.append("\n".join(env_lines))
    return "\n\n".join(blocks)


@dataclass(frozen=True)
class CodexFixture:
    home: Path
    codex_home: Path
    project: Path
    user_file: Path  # <CODEX_HOME>/config.toml
    project_file: Path  # <project>/.codex/config.toml
    env: dict[str, str] = field(default_factory=dict)


def codex_fixture(
    root: Path,
    *,
    user_servers: Mapping[str, ServerSpec] | None = None,
    project_servers: Mapping[str, ServerSpec] | None = None,
    trust_project: bool = True,
    extra_user_toml: str = "",
) -> CodexFixture:
    """Write Codex's ``config.toml`` (and the project's ``.codex/config.toml``) under ``root``.

    A server is ``{"command": str, "args": [str], "env": {name: value}}`` or ``{"url": str}``.
    Trust is ``[projects.'<native project path>'] trust_level = "trusted"`` in the user file.
    """
    home = root / "home"
    codex_home = home / ".codex"
    project = root / "project"
    project.mkdir(parents=True, exist_ok=True)
    env = isolated_environment(home)
    env["CODEX_HOME"] = str(codex_home)

    parts: list[str] = []
    if extra_user_toml:
        parts.append(extra_user_toml.strip("\n"))
    if user_servers:
        parts.append(_codex_servers_toml(user_servers))
    if trust_project:
        parts.append(f'[projects.{toml_string(str(project))}]\ntrust_level = "trusted"')
    user_file = _write(codex_home / "config.toml", "\n\n".join(parts) + "\n")
    project_file = project / ".codex" / "config.toml"
    if project_servers is not None:
        _write(project_file, _codex_servers_toml(project_servers) + "\n")
    return CodexFixture(home, codex_home, project, user_file, project_file, env)


# --- Gemini CLI --------------------------------------------------------------------------------


@dataclass(frozen=True)
class GeminiFixture:
    home: Path
    project: Path
    user_file: Path  # <GEMINI_CLI_HOME>/.gemini/settings.json
    project_file: Path  # <project>/.gemini/settings.json
    system_file: Path  # GEMINI_CLI_SYSTEM_SETTINGS_PATH
    env: dict[str, str] = field(default_factory=dict)


def gemini_settings_text(
    servers: Mapping[str, ServerSpec],
    *,
    comments: bool = False,
) -> str:
    """``settings.json`` text with ``mcpServers``; ``comments`` adds ``//`` lines (JSONC)."""
    data = {"mcpServers": {name: dict(spec) for name, spec in servers.items()}}
    text = json_text(data)
    if not comments:
        return text
    lines = ["// Gemini CLI settings (test fixture)"]
    for line in text.split("\n"):
        if line.startswith('  "mcpServers"'):
            lines.append("  // MCP servers")
        lines.append(line)
    return "\n".join(lines)


def gemini_fixture(
    root: Path,
    *,
    user_servers: Mapping[str, ServerSpec] | None = None,
    project_servers: Mapping[str, ServerSpec] | None = None,
    system_servers: Mapping[str, ServerSpec] | None = None,
    comments: bool = False,
) -> GeminiFixture:
    """Write Gemini CLI user, project and system ``settings.json`` files under ``root``.

    A server is ``{"command": str, "args": [str], "env": {..}}`` or ``{"httpUrl": str}``. With
    ``comments`` the files carry ``//`` comments, which the CLI accepts.
    """
    home = root / "home"
    project = root / "project"
    project.mkdir(parents=True, exist_ok=True)
    system_dir = root / "gemini-system"
    env = isolated_environment(home)
    env["GEMINI_CLI_HOME"] = str(home)
    system_file = system_dir / "settings.json"
    env["GEMINI_CLI_SYSTEM_SETTINGS_PATH"] = str(system_file)
    env["GEMINI_CLI_SYSTEM_DEFAULTS_PATH"] = str(system_dir / "system-defaults.json")

    user_file = home / ".gemini" / "settings.json"
    project_file = project / ".gemini" / "settings.json"
    for path, servers in (
        (user_file, user_servers),
        (project_file, project_servers),
        (system_file, system_servers),
    ):
        if servers is not None:
            _write(path, gemini_settings_text(servers, comments=comments))
    return GeminiFixture(home, project, user_file, project_file, system_file, env)
