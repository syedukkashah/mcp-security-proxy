"""Shared test configuration: the real-client-config guard (ADR-0016).

The onboarding code reads and edits MCP client configuration files, so no test may touch the
developer's real ones. This module does these things, once, when pytest loads it:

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
3. The opt-in real-model test (``tests/integration/transport/test_proxy_real_guard.py``) needs
   the guard model files, which normally live under the proxy's real data directory. Only when
   ``MCP_GUARD_TRANSPORT_MODELS=1`` is set, the directory named by ``MCP_GUARD_MODELS_DIR`` (an
   absolute path disjoint from client/config/state locations, except for the default
   ``guard/models`` subtree when proxy storage roots alias) becomes a read-only allowance.
   A read must resolve inside the original allowed model root; resolution is never cached.
   Write-mode opens, file-system changes there, and ancestor removals/relocations are blocked.
   Everything else stays protected, including
   the real default model directory when the allowance names another directory (ADR-0009).

This is a test tripwire, not an OS security sandbox. Hooks see this process only; subprocesses
inherit the redirected environment but not the hook. Under opt-in, descriptor-relative
mutations and the wrapped ``os.open`` are conservatively refused. Previously captured/native
open calls, existing descriptors, hard links and concurrent filesystem races are not covered.
``tests/integration/test_client_config_guard.py`` and ``test_models_allowance_guard.py`` run
pytest subprocesses against throwaway "real" homes, never actual model or config contents.
"""

from __future__ import annotations

import os
import shutil
import sys
import tempfile
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path

import platformdirs
import pytest

GUARD_NAME = "real-client-config-guard"
APP_NAME = "mcp-security-proxy"
MODELS_OPT_IN = "MCP_GUARD_TRANSPORT_MODELS"
MODELS_DIR_VARIABLE = "MCP_GUARD_MODELS_DIR"
# Any of these open flags, or a mode with one of these characters, makes an open a write.
_WRITE_FLAGS = os.O_WRONLY | os.O_RDWR | os.O_APPEND | os.O_CREAT | os.O_TRUNC | os.O_EXCL
_WRITE_MODE_CHARACTERS = frozenset("wax+")
# File-system changes, with how many leading arguments are paths (``os.replace`` raises
# ``os.rename``). Checked against the read-only models allowance only.
_MUTATING_EVENTS = {
    "os.mkdir": 1,
    "os.rename": 2,
    "os.remove": 1,
    "os.rmdir": 1,
    "os.symlink": 2,
    "os.link": 2,
    "os.truncate": 1,
    "os.chmod": 1,
    "os.chown": 1,
    "os.chflags": 1,
    "os.lchflags": 1,
    "os.utime": 1,
    "shutil.rmtree": 1,
}
_ANCESTOR_EVENTS = frozenset({"os.rename", "os.remove", "os.rmdir", "shutil.rmtree"})
# Audit argument positions carrying a directory descriptor. A relative path cannot be
# interpreted against cwd when a descriptor was supplied (open events omit it entirely).
_DIR_FD_ARGUMENTS = {
    "os.mkdir": (2,),
    "os.rename": (2, 3),
    "os.remove": (1,),
    "os.rmdir": (1,),
    "os.symlink": (2,),
    "os.link": (2, 3),
    "os.chmod": (2,),
    "os.chown": (3,),
    "os.utime": (3,),
    "shutil.rmtree": (1,),
}
_ORIGINAL_OS_OPEN = os.open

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
    models_allowance: tuple[str, ...] = ()  # read-only, opt-in only (see the module docstring)
    models_forbidden: tuple[str, ...] = ()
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


@dataclass(frozen=True)
class _ProxyPaths:
    data: tuple[str, ...]
    config: tuple[str, ...]
    state: tuple[str, ...]

    @property
    def all(self) -> tuple[str, ...]:
        return tuple(dict.fromkeys(self.data + self.config + self.state))


def compute_proxy_paths() -> _ProxyPaths:
    """The proxy's data, config and state directories, as ``platformdirs`` names them now.

    ``platformdirs`` reads the process environment (and on Windows the known-folder API), so
    this is called before the environment is isolated.
    """
    return _ProxyPaths(
        _normalize(str(platformdirs.user_data_path(APP_NAME, appauthor=False))),
        _normalize(str(platformdirs.user_config_path(APP_NAME, appauthor=False))),
        _normalize(str(platformdirs.user_state_path(APP_NAME, appauthor=False))),
    )


def _models_forbidden(clients: tuple[str, ...], proxy: _ProxyPaths) -> tuple[str, ...]:
    # An aliased data/config/state root permits only its default guard/models subtree;
    # compute_models_allowance checks that special case. Never subtract client paths.
    return clients + tuple(
        form for role in (proxy.config, proxy.state) if role[-1] != proxy.data[-1] for form in role
    )


def compute_models_allowance(
    env: Mapping[str, str], clients: tuple[str, ...], proxy: _ProxyPaths
) -> tuple[str, ...]:
    """The read-only models directory (normalised forms), or ``()`` without the opt-in.

    Reject overlap in either direction with client/config/state locations and reject
    ancestors of data roots. If config/state alias data, allow only the default
    guard/models subtree there. A disjoint standalone directory is also permitted.
    """
    if env.get(MODELS_OPT_IN) != "1" or not env.get(MODELS_DIR_VARIABLE):
        return ()
    value = env[MODELS_DIR_VARIABLE]
    if not os.path.isabs(value):
        raise RuntimeError(f"{GUARD_NAME}: {MODELS_DIR_VARIABLE} must be an absolute path")
    forms = _normalize(value)
    protected = clients + proxy.all
    forbidden = _models_forbidden(clients, proxy)
    default = _normalize(os.path.join(proxy.data[0], "guard", "models"))
    aliased_role = any(
        role[-1] == proxy.data[-1] and any(_is_protected(form, role) for form in forms)
        for role in (proxy.config, proxy.state)
    )
    if (
        any(_is_protected(path, forms) for path in protected)
        or any(_is_protected(form, forbidden) for form in forms)
        or (
            aliased_role
            and not (
                all(_is_protected(form, default) for form in forms)
                and _is_protected(forms[-1], (default[-1],))
            )
        )
    ):
        raise RuntimeError(
            f"{GUARD_NAME}: {MODELS_DIR_VARIABLE} overlaps a protected location: {value}"
        )
    return forms


def is_write_open(mode: object, flags: object) -> bool:
    """Whether an ``open`` audit event's mode string or flags ask for more than reading."""
    if isinstance(mode, str) and _WRITE_MODE_CHARACTERS.intersection(mode):
        return True
    return isinstance(flags, int) and bool(flags & _WRITE_FLAGS)


def _is_protected(candidate: str, protected: tuple[str, ...]) -> bool:
    return any(
        candidate == path or candidate.startswith(path.rstrip(os.sep) + os.sep)
        for path in protected
    )


def _path_forms(target: object) -> tuple[str, tuple[str, ...]] | None:
    """The text and comparable forms of an audit-event path argument, or ``None``."""
    if isinstance(target, int):  # a file descriptor: its open event already named the path
        return None
    try:
        text = os.fsdecode(target)  # type: ignore[arg-type]
        return text, _normalize(text)
    except (TypeError, ValueError, OSError):
        return None


def _block(message: str) -> None:
    _STATE.violations.append(message)
    raise RealClientConfigAccessError(message)


def _check_open(args: tuple[object, ...]) -> None:
    found = _path_forms(args[0])
    if found is None:
        return
    text, forms = found
    allowance = _STATE.models_allowance
    if allowance and any(_is_protected(form, allowance) for form in forms):
        mode = args[1] if len(args) > 1 else None
        flags = args[2] if len(args) > 2 else None
        if is_write_open(mode, flags):
            _block(f"{GUARD_NAME}: blocked write open in the read-only models directory: {text}")
        if (
            _normalize(allowance[0])[-1] != allowance[-1]
            or not _is_protected(forms[-1], (allowance[-1],))
            or any(_is_protected(form, _STATE.models_forbidden) for form in forms)
        ):
            _block(f"{GUARD_NAME}: blocked models read outside its permitted resolved root: {text}")
        return
    if any(_is_protected(form, _STATE.protected) for form in forms):
        _block(f"{GUARD_NAME}: blocked open of a real client-config or proxy path: {text}")


def _check_mutation(event: str, args: tuple[object, ...]) -> None:
    allowance = _STATE.models_allowance
    if any(
        len(args) > index and isinstance(args[index], int) and args[index] != -1
        for index in _DIR_FD_ARGUMENTS.get(event, ())
    ) and any(
        isinstance(path, (str, bytes)) and not os.path.isabs(path)
        for path in args[: _MUTATING_EVENTS[event]]
    ):
        _block(f"{GUARD_NAME}: blocked descriptor-relative {event} with a models allowance")
    for target in args[: _MUTATING_EVENTS[event]]:
        found = _path_forms(target)
        if found is not None and any(
            _is_protected(form, allowance)
            or (event in _ANCESTOR_EVENTS and _is_protected(allowance[-1], (form,)))
            or (event in _ANCESTOR_EVENTS and _is_protected(allowance[0], (form,)))
            for form in found[1]
        ):
            _block(f"{GUARD_NAME}: blocked {event} in the read-only models directory: {found[0]}")


def _guarded_os_open(
    path: str | bytes | os.PathLike[str] | os.PathLike[bytes],
    flags: int,
    mode: int = 0o777,
    *,
    dir_fd: int | None = None,
) -> int:
    # CPython's open audit event has no dir_fd; do not silently resolve against cwd.
    # There is no portable fd-to-path operation. Refuse this ambiguous form under opt-in.
    if _STATE.active and _STATE.models_allowance and dir_fd is not None and not os.path.isabs(path):
        _block(f"{GUARD_NAME}: blocked descriptor-relative open with a models allowance")
    return _ORIGINAL_OS_OPEN(path, flags, mode, dir_fd=dir_fd)


def _audit_hook(event: str, args: tuple[object, ...]) -> None:
    if not _STATE.active or not args:
        return
    if event == "open":
        _check_open(args)
    elif _STATE.models_allowance and event in _MUTATING_EVENTS:
        _check_mutation(event, args)


def _isolate(root: Path) -> None:
    """Point every home and client variable at ``root`` and create the directories."""
    # A developer's own Claude Code session ID would link every proxy a test starts to one
    # session (ADR-0013 section 4, ADR-0024 section 5). Tests that need a link set it themselves.
    os.environ.pop("CLAUDE_CODE_SESSION_ID", None)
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
    proxy = compute_proxy_paths()
    clients = compute_protected_paths(os.environ)
    protected = clients + tuple(path for path in proxy.all if path not in clients)
    root = Path(tempfile.mkdtemp(prefix="mcp-sp-isolated-")).resolve()
    if _is_protected(os.path.normcase(str(root)), protected):
        shutil.rmtree(root, ignore_errors=True)
        raise RuntimeError(f"{GUARD_NAME}: the temporary directory is inside a client config path")
    allowance = compute_models_allowance(os.environ, clients, proxy)
    _STATE.protected = protected
    _STATE.models_allowance = allowance
    _STATE.proxy_paths = proxy.all
    _STATE.models_forbidden = _models_forbidden(clients, proxy)
    _STATE.root = root
    _isolate(root)
    _STATE.active = True
    sys.addaudithook(_audit_hook)
    if allowance:
        os.open = _guarded_os_open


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
def models_allowance() -> tuple[str, ...]:
    """The read-only models directory (normalised), empty unless the real-model opt-in is set."""
    return _STATE.models_allowance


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
        # POSIX rmtree uses descriptor-relative calls internally. Only our own isolated
        # temporary tree is cleaned here, after violation reporting/session status.
        active = _STATE.active
        _STATE.active = False
        try:
            shutil.rmtree(_STATE.root, ignore_errors=True)
        finally:
            _STATE.active = active
