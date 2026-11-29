"""Where each client keeps its MCP configuration, computed from an injected environment.

Every path comes from the ``env`` mapping and the project path passed in, never from
``os.environ``, ``Path.home()`` or ``platformdirs`` (ADR-0016, decision 2), so tests point the
clients' own variables at a temporary root and can never reach a real configuration. A value
that is not an absolute path on this OS counts as unset. The client facts are those of the
Phase 5 plan (section 2, facts 13-16) and the kickoff spike
(``docs/research/phase-5/P5-00s-client-spike.md``).

The only I/O here is listing Claude Desktop's per-package directories; nothing is opened.
"""

from __future__ import annotations

import sys
from collections.abc import Mapping
from enum import StrEnum
from pathlib import Path

__all__ = [
    "OsFamily",
    "claude_code_managed_files",
    "claude_code_project_file",
    "claude_code_user_file",
    "claude_desktop_files",
    "codex_project_file",
    "codex_user_file",
    "current_os_family",
    "env_path",
    "gemini_project_file",
    "gemini_system_defaults_file",
    "gemini_system_settings_file",
    "gemini_user_file",
    "home_dir",
    "project_root",
]


class OsFamily(StrEnum):
    """The OS family whose path conventions apply. Injectable so tests cover every family."""

    WINDOWS = "windows"
    MACOS = "macos"
    LINUX = "linux"


def current_os_family() -> OsFamily:
    if sys.platform == "win32":
        return OsFamily.WINDOWS
    if sys.platform == "darwin":
        return OsFamily.MACOS
    return OsFamily.LINUX


def _absolute(text: str) -> Path | None:
    path = Path(text)
    return path if text and path.is_absolute() else None


def env_path(env: Mapping[str, str], name: str, os_family: OsFamily) -> Path | None:
    """``env[name]`` as an absolute path, or ``None``. Names are case-insensitive on Windows."""
    value = env.get(name)
    if value is None and os_family is OsFamily.WINDOWS:
        folded = name.casefold()
        matches = [v for k, v in env.items() if k.casefold() == folded]
        value = matches[0] if len(matches) == 1 else None
    return None if value is None else _absolute(value)


def home_dir(env: Mapping[str, str], os_family: OsFamily) -> Path | None:
    """The home directory as the clients see it: ``USERPROFILE`` on Windows, else ``HOME``."""
    name = "USERPROFILE" if os_family is OsFamily.WINDOWS else "HOME"
    return env_path(env, name, os_family)


def project_root(project: Path | None) -> Path | None:
    """Check the project path: it must be absolute, because locations are never relative."""
    if project is not None and not project.is_absolute():
        raise ValueError("the project path must be absolute")
    return project


# --- Claude Code (fact 13; spike rows 1-2) -----------------------------------------------------


def claude_code_user_file(env: Mapping[str, str], os_family: OsFamily) -> Path | None:
    """``<CLAUDE_CONFIG_DIR or home>/.claude.json``: user and local servers (spike row 1)."""
    base = env_path(env, "CLAUDE_CONFIG_DIR", os_family) or home_dir(env, os_family)
    return None if base is None else base / ".claude.json"


def claude_code_project_file(project: Path) -> Path:
    return project / ".mcp.json"


def claude_code_managed_files(env: Mapping[str, str], os_family: OsFamily) -> list[Path]:
    """Enterprise ``managed-mcp.json`` files: listed, never written. Not verified by a client run.

    Windows has two documented locations: under ``%ProgramFiles%`` (current Claude Code docs)
    and under ``%ProgramData%`` (older versions).
    """
    if os_family is OsFamily.WINDOWS:
        found: list[Path] = []
        program_files = env_path(env, "ProgramFiles", os_family)
        if program_files is not None:
            found.append(program_files / "ClaudeCode" / "managed-mcp.json")
        program_data = env_path(env, "PROGRAMDATA", os_family) or _absolute("C:\\ProgramData")
        if program_data is not None:
            found.append(program_data / "ClaudeCode" / "managed-mcp.json")
        return found
    default = (
        "/Library/Application Support/ClaudeCode/managed-mcp.json"
        if os_family is OsFamily.MACOS
        else "/etc/claude-code/managed-mcp.json"
    )
    # Not absolute when this runs on Windows: such a location cannot exist here.
    path = _absolute(default)
    return [] if path is None else [path]


# --- Claude Desktop (ADR-0016, note on Phase 5 revision 2) -------------------------------------

_DESKTOP_FILE = "claude_desktop_config.json"


def claude_desktop_files(env: Mapping[str, str], os_family: OsFamily) -> list[Path]:
    """Every ``claude_desktop_config.json`` Claude Desktop may read (one per installation)."""
    found: list[Path] = []
    if os_family is OsFamily.WINDOWS:
        # Microsoft Store (MSIX) build: one ``claude_<id>`` folder per package; verified on the
        # owner's machine.
        local = env_path(env, "LOCALAPPDATA", os_family)
        if local is not None:
            data = local / "Claude-Data"
            try:
                children = sorted(data.iterdir())
            except OSError:
                children = []
            found += [
                child / _DESKTOP_FILE
                for child in children
                if child.name.casefold().startswith("claude_") and child.is_dir()
            ]
        # Installer (non-MSIX) build: documented location, not verified by a client run.
        roaming = env_path(env, "APPDATA", os_family)
        if roaming is not None:
            found.append(roaming / "Claude" / _DESKTOP_FILE)
    elif os_family is OsFamily.MACOS:
        # Documented location, not verified by a client run (CI has no macOS).
        home = home_dir(env, os_family)
        if home is not None:
            found.append(home / "Library" / "Application Support" / "Claude" / _DESKTOP_FILE)
    return found


# --- Codex CLI (fact 14; spike rows 5-7) -------------------------------------------------------


def codex_user_file(env: Mapping[str, str], os_family: OsFamily) -> Path | None:
    """``<CODEX_HOME or home/.codex>/config.toml``."""
    base = env_path(env, "CODEX_HOME", os_family)
    if base is None:
        home = home_dir(env, os_family)
        base = None if home is None else home / ".codex"
    return None if base is None else base / "config.toml"


def codex_project_file(project: Path) -> Path:
    """Read by Codex only when the user file trusts the project (spike row 5)."""
    return project / ".codex" / "config.toml"


# --- Gemini CLI (fact 15; spike row 10, from source, the CLI was never run) ----------------------


def gemini_user_file(env: Mapping[str, str], os_family: OsFamily) -> Path | None:
    """``<GEMINI_CLI_HOME or home>/.gemini/settings.json``."""
    base = env_path(env, "GEMINI_CLI_HOME", os_family) or home_dir(env, os_family)
    return None if base is None else base / ".gemini" / "settings.json"


def gemini_project_file(project: Path) -> Path:
    return project / ".gemini" / "settings.json"


def gemini_system_settings_file(env: Mapping[str, str], os_family: OsFamily) -> Path | None:
    """``GEMINI_CLI_SYSTEM_SETTINGS_PATH``, else the CLI's fixed per-OS default."""
    configured = env_path(env, "GEMINI_CLI_SYSTEM_SETTINGS_PATH", os_family)
    if configured is not None:
        return configured
    default = {
        OsFamily.WINDOWS: "C:\\ProgramData\\gemini-cli\\settings.json",
        OsFamily.MACOS: "/Library/Application Support/GeminiCli/settings.json",
        OsFamily.LINUX: "/etc/gemini-cli/settings.json",
    }[os_family]
    # A default of another OS family is not absolute here; such a location cannot exist.
    return _absolute(default)


def gemini_system_defaults_file(env: Mapping[str, str], os_family: OsFamily) -> Path | None:
    """``GEMINI_CLI_SYSTEM_DEFAULTS_PATH``, else ``system-defaults.json`` beside the settings."""
    configured = env_path(env, "GEMINI_CLI_SYSTEM_DEFAULTS_PATH", os_family)
    if configured is not None:
        return configured
    settings = gemini_system_settings_file(env, os_family)
    return None if settings is None else settings.parent / "system-defaults.json"
