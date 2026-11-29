"""Shared test configuration: the real-client-config guard (ADR-0016).

The onboarding code reads and edits MCP client configuration files, so no test may touch the
developer's real ones. This module does two things, once, when pytest loads it:

1. It computes every real client-config location from the *original* environment (Claude Code,
   Codex, Gemini CLI and Claude Desktop), and the proxy's own real data, config and state
   directories as ``platformdirs`` names them. Then it points the home, XDG, client and
   ``WIN_PD_OVERRIDE_*`` environment variables at a fresh temporary root; on Windows,
   ``platformdirs`` asks the known-folder API and ignores ``APPDATA`` and ``LOCALAPPDATA``, so
   only ``WIN_PD_OVERRIDE_*`` moves the proxy's directories reliably (a redirected folder
   would not follow ``USERPROFILE``). ``PATH``, ``TEMP``, ``TMP`` and ``TMPDIR`` are left
   alone.
2. It installs an audit hook on ``open`` events. Opening anything at or under a real location
   raises, and the session is marked failed (non-zero exit status) even if a test swallows the
   exception. Messages name the guard and the path, never file contents.

The hook sees this process only. Subprocesses are covered by the environment variables, which
they inherit. ``tests/integration/test_client_config_guard.py`` proves the guard works by running
pytest in a subprocess against a throwaway "real" home.
"""

from __future__ import annotations

import os
import shutil
import sys
import tempfile
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

import platformdirs
import pytest

GUARD_NAME = "real-client-config-guard"
APP_NAME = "mcp-security-proxy"

# Variables pointed at the temporary root. PATH, TEMP, TMP and TMPDIR are deliberately absent.
ISOLATED_VARIABLES = (
    "HOME",
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_STATE_HOME",
    "XDG_CACHE_HOME",
    "CLAUDE_CONFIG_DIR",
    "CODEX_HOME",
    "GEMINI_CLI_HOME",
    "GEMINI_CLI_SYSTEM_SETTINGS_PATH",
    "GEMINI_CLI_SYSTEM_DEFAULTS_PATH",
    "WIN_PD_OVERRIDE_APPDATA",
    "WIN_PD_OVERRIDE_LOCAL_APPDATA",
    "WIN_PD_OVERRIDE_COMMON_APPDATA",
)


class RealClientConfigAccessError(RuntimeError):
    """A test opened a real MCP client configuration path."""


@dataclass
class _GuardState:
    protected: tuple[str, ...] = ()
    proxy_paths: tuple[str, ...] = ()
    root: Path | None = None
    violations: list[str] = field(default_factory=list)
    active: bool = False


_STATE = _GuardState()


def _normalize(path: str) -> tuple[str, ...]:
    """The comparable forms of ``path``: absolute, and with links resolved."""
    absolute = os.path.normcase(os.path.abspath(path))
    resolved = os.path.normcase(os.path.realpath(path))
    return (absolute,) if absolute == resolved else (absolute, resolved)


def _home_candidates(env: Mapping[str, str]) -> list[str]:
    """Home directories as the clients see them: USERPROFILE on Windows, HOME elsewhere."""
    primary, other = ("USERPROFILE", "HOME") if os.name == "nt" else ("HOME", "USERPROFILE")
    found = [env.get(primary, ""), os.path.expanduser("~")]
    # HOME is also set on Windows by some shells; only trust it when it is a drive-letter path.
    if os.name != "nt" or os.path.splitdrive(env.get(other, ""))[0]:
        found.append(env.get(other, ""))
    homes: list[str] = []
    for home in found:
        if home and os.path.isabs(home) and home not in homes:
            homes.append(home)
    return homes


def _store_claude_packages(packages: str) -> list[str]:
    """Microsoft Store packages of Claude Desktop: directory names only, nothing opened inside."""
    try:
        names = os.listdir(packages)
    except OSError:
        return []
    return [os.path.join(packages, n) for n in names if n.casefold().startswith("claude")]


def _absolute(env: Mapping[str, str], name: str) -> str:
    """``env[name]`` when it is an absolute path on this OS, else an empty string."""
    value = env.get(name, "")
    return value if value and os.path.isabs(value) else ""


def compute_protected_paths(env: Mapping[str, str]) -> tuple[str, ...]:
    """Every real client-config location, derived from ``env`` (the original environment)."""
    raw: list[str] = []
    for home in _home_candidates(env):
        raw += [
            os.path.join(home, ".claude.json"),
            os.path.join(home, ".claude"),
            os.path.join(home, ".codex"),
            os.path.join(home, ".gemini"),
            os.path.join(home, "Library", "Application Support", "Claude"),
        ]
    gemini_home = _absolute(env, "GEMINI_CLI_HOME")
    if gemini_home:
        raw.append(os.path.join(gemini_home, ".gemini"))
    for name in (
        "CLAUDE_CONFIG_DIR",
        "CODEX_HOME",
        "GEMINI_CLI_SYSTEM_SETTINGS_PATH",
        "GEMINI_CLI_SYSTEM_DEFAULTS_PATH",
    ):
        value = _absolute(env, name)
        if value:
            raw.append(value)
    app_data = _absolute(env, "APPDATA")
    if app_data:
        raw.append(os.path.join(app_data, "Claude"))
    # Fixed system and managed locations that later adapters may compute as constants. A path of
    # the other OS family would only turn into a relative path here, so each set is per OS.
    if os.name == "nt":
        raw += [
            "C:\\ProgramData\\gemini-cli",
            "C:\\ProgramData\\ClaudeCode",
            "C:\\Program Files\\ClaudeCode",
        ]
    else:
        raw += [
            "/etc/gemini-cli",
            "/etc/claude-code",
            "/etc/codex",
            "/Library/Application Support/ClaudeCode",
        ]
    program_data = _absolute(env, "PROGRAMDATA")
    if program_data:
        raw.append(os.path.join(program_data, "gemini-cli"))
        raw.append(os.path.join(program_data, "ClaudeCode"))
    program_files = _absolute(env, "ProgramFiles") if os.name == "nt" else ""
    if program_files:
        # Newer Claude Code docs place managed-mcp.json here on Windows.
        raw.append(os.path.join(program_files, "ClaudeCode"))
    local_app_data = _absolute(env, "LOCALAPPDATA")
    if local_app_data:
        raw += _store_claude_packages(os.path.join(local_app_data, "Packages"))
        if os.name == "nt":
            # Claude Desktop (MSIX build) keeps its configuration in a per-package folder here.
            raw.append(os.path.join(local_app_data, "Claude-Data"))
    found: list[str] = []
    for path in raw:
        for form in _normalize(path):
            if form not in found:
                found.append(form)
    return tuple(found)


def compute_proxy_paths() -> tuple[str, ...]:
    """The proxy's data, config and state directories, as ``platformdirs`` names them now.

    ``platformdirs`` reads the process environment (and on Windows the known-folder API), so
    this is called before the environment is isolated.
    """
    raw = [
        platformdirs.user_data_path(APP_NAME, appauthor=False),
        platformdirs.user_config_path(APP_NAME, appauthor=False),
        platformdirs.user_state_path(APP_NAME, appauthor=False),
    ]
    found: list[str] = []
    for path in raw:
        for form in _normalize(str(path)):
            if form not in found:
                found.append(form)
    return tuple(found)


def _is_protected(candidate: str, protected: tuple[str, ...]) -> bool:
    return any(candidate == path or candidate.startswith(path + os.sep) for path in protected)


@lru_cache(maxsize=8192)
def _forms(path: str) -> tuple[str, ...]:
    return _normalize(path)


def _audit_hook(event: str, args: tuple[object, ...]) -> None:
    if event != "open" or not _STATE.active or not args:
        return
    target = args[0]
    if isinstance(target, int):  # a file descriptor: its open event already named the path
        return
    try:
        text = os.fsdecode(target)  # type: ignore[arg-type]
        forms = _forms(text)
    except (TypeError, ValueError, OSError):
        return
    if any(_is_protected(form, _STATE.protected) for form in forms):
        message = f"{GUARD_NAME}: blocked open of a real client-config or proxy path: {text}"
        _STATE.violations.append(message)
        raise RealClientConfigAccessError(message)


def _isolate(root: Path) -> None:
    """Point every home and client variable at ``root`` and create the directories."""
    home = root / "home"
    directories = {
        "HOME": home,
        "USERPROFILE": home,
        "APPDATA": root / "appdata",
        "LOCALAPPDATA": root / "localappdata",
        "XDG_CONFIG_HOME": root / "xdg" / "config",
        "XDG_DATA_HOME": root / "xdg" / "data",
        "XDG_STATE_HOME": root / "xdg" / "state",
        "XDG_CACHE_HOME": root / "xdg" / "cache",
        "CLAUDE_CONFIG_DIR": root / "claude-config",
        "CODEX_HOME": root / "codex-home",
        "GEMINI_CLI_HOME": root / "gemini-home",
        # platformdirs on Windows: without these it asks the known-folder API (see above).
        "WIN_PD_OVERRIDE_APPDATA": root / "appdata",
        "WIN_PD_OVERRIDE_LOCAL_APPDATA": root / "localappdata",
        "WIN_PD_OVERRIDE_COMMON_APPDATA": root / "programdata",
    }
    for name, directory in directories.items():
        directory.mkdir(parents=True, exist_ok=True)
        os.environ[name] = str(directory)
    system = root / "gemini-system"
    system.mkdir(parents=True, exist_ok=True)
    os.environ["GEMINI_CLI_SYSTEM_SETTINGS_PATH"] = str(system / "settings.json")
    os.environ["GEMINI_CLI_SYSTEM_DEFAULTS_PATH"] = str(system / "system-defaults.json")


def _install() -> None:
    if _STATE.active:
        return
    # Compute the real locations first, from the untouched environment.
    proxy_paths = compute_proxy_paths()
    protected = compute_protected_paths(os.environ)
    protected += tuple(path for path in proxy_paths if path not in protected)
    root = Path(tempfile.mkdtemp(prefix="mcp-sp-isolated-")).resolve()
    if _is_protected(os.path.normcase(str(root)), protected):
        shutil.rmtree(root, ignore_errors=True)
        raise RuntimeError(f"{GUARD_NAME}: the temporary directory is inside a client config path")
    _STATE.protected = protected
    _STATE.proxy_paths = proxy_paths
    _STATE.root = root
    _isolate(root)
    _STATE.active = True
    sys.addaudithook(_audit_hook)


_install()


@pytest.fixture(scope="session")
def isolated_root() -> Path:
    """The temporary root the home and client environment variables point into."""
    assert _STATE.root is not None
    return _STATE.root


@pytest.fixture(scope="session")
def protected_client_paths() -> tuple[str, ...]:
    """The real client-config locations (normalised) that opens are blocked from."""
    return _STATE.protected


@pytest.fixture(scope="session")
def protected_proxy_paths() -> tuple[str, ...]:
    """The proxy's real data, config and state directories (normalised), also blocked."""
    return _STATE.proxy_paths


@pytest.fixture(scope="session")
def isolated_variables() -> tuple[str, ...]:
    """The environment variables the guard points at the temporary root."""
    return ISOLATED_VARIABLES


@pytest.fixture(scope="session")
def protected_paths_for() -> Callable[[Mapping[str, str]], tuple[str, ...]]:
    """``compute_protected_paths``: the real locations a given environment would name."""
    return compute_protected_paths


@pytest.hookimpl(trylast=True)
def pytest_sessionfinish(session: pytest.Session) -> None:
    if _STATE.violations:
        session.exitstatus = pytest.ExitCode.TESTS_FAILED


def pytest_terminal_summary(terminalreporter: pytest.TerminalReporter) -> None:
    if _STATE.violations:
        terminalreporter.write_sep("=", f"{GUARD_NAME}: the session FAILED", red=True)
        for message in _STATE.violations:
            terminalreporter.write_line(message)


def pytest_unconfigure() -> None:
    if _STATE.root is not None:
        shutil.rmtree(_STATE.root, ignore_errors=True)
