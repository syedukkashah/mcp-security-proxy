"""Helpers for the onboarding end-to-end tests (ADR-0016; Phase 5 plan 4.6-4.10, exit criteria).

* ``Sandbox``: a throwaway root under ``tmp_path`` with every environment override pointing
  inside it: the client variables from ``clients_support``, ``PROGRAMDATA``/``ProgramFiles``,
  and platformdirs' ``WIN_PD_OVERRIDE_*`` variables, without which Windows known-folder APIs
  take precedence over ``APPDATA``/``LOCALAPPDATA`` (``docs/research/phase-4/P4-00s-closeout.md``).
  The proxy's default policy, pins, events and the onboarding data root therefore all resolve
  inside the root, in this process and in every subprocess.
* ``ConsentPrompter``: answers the per-server questions by server name and every other
  question with a fixed answer, recording what was shown.
* ``wrapped_entry``: the command, arguments and environment a client would start, read from the
  written file with ``json``/``tomllib`` rather than through the adapters.

Nothing here reads or writes outside the root, except the short runtime directory the caller
passes for the approval endpoint (a Unix socket path must stay short).
"""

from __future__ import annotations

import json
import os
import shutil
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path

import platformdirs
from clients_cases import parsed_entry

from mcp_security_proxy.clients.model import ProtectedRecord

APP_NAME = "mcp-security-proxy"
# The variables tests/conftest.py points at its own root; a subprocess must not inherit them
# unless the fixture sets them, or a client would look in the guard's root instead.
GUARD_VARIABLES = (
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
)


def installed_proxy() -> str:
    """The installed console script, as ``protect`` finds it (``shutil.which``)."""
    found = shutil.which(APP_NAME)
    assert found is not None, (
        "installed mcp-security-proxy console script was not found on PATH; run uv sync --locked"
    )
    return found


@contextmanager
def patched_environ(values: Mapping[str, str]) -> Iterator[None]:
    saved = {name: os.environ.get(name) for name in values}
    os.environ.update(values)
    try:
        yield
    finally:
        for name, value in saved.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value


@dataclass(frozen=True)
class Sandbox:
    root: Path
    client_env: dict[str, str]  # from the fixture builders
    overrides: dict[str, str] = field(default_factory=dict)

    @classmethod
    def create(cls, root: Path, client_env: Mapping[str, str]) -> Sandbox:
        overrides = {
            "PROGRAMDATA": str(root / "programdata"),
            "ProgramFiles": str(root / "programfiles"),
            "WIN_PD_OVERRIDE_APPDATA": client_env["APPDATA"],
            "WIN_PD_OVERRIDE_LOCAL_APPDATA": client_env["LOCALAPPDATA"],
            "WIN_PD_OVERRIDE_COMMON_APPDATA": str(root / "programdata"),
        }
        sandbox = cls(root, dict(client_env), overrides)
        for path in (sandbox.policy_path, sandbox.data_root, sandbox.state_dir):
            assert path.is_relative_to(root), path
        return sandbox

    @property
    def env(self) -> dict[str, str]:
        """The environment a client launched in the sandbox would have (inherited + overrides)."""
        env = {k: v for k, v in os.environ.items() if k not in GUARD_VARIABLES}
        env.update(self.client_env)
        env.update(self.overrides)
        return env

    def _resolve(self) -> tuple[Path, Path, Path]:
        with patched_environ({**self.client_env, **self.overrides}):
            return (
                platformdirs.user_config_path(APP_NAME, appauthor=False) / "policy.toml",
                platformdirs.user_data_path(APP_NAME, appauthor=False) / "clients",
                platformdirs.user_state_path(APP_NAME, appauthor=False),
            )

    @property
    def policy_path(self) -> Path:
        """The proxy's default policy path inside the sandbox (``cli`` uses the same call)."""
        return self._resolve()[0]

    @property
    def data_root(self) -> Path:
        """Backups, state and lock of ``protect``/``restore`` (``clients.ui.data_root``)."""
        return self._resolve()[1]

    @property
    def state_dir(self) -> Path:
        """Where a proxy writes its default pins and events."""
        return self._resolve()[2]


@dataclass
class ConsentPrompter:
    """Says yes to the servers in ``protect``, no to every other server, ``final`` otherwise."""

    protect: frozenset[str]
    final: bool = True
    output: list[str] = field(default_factory=list)
    questions: list[str] = field(default_factory=list)

    def write(self, text: str) -> None:
        self.output.append(text)

    def confirm(self, question: str) -> bool:
        self.questions.append(question)
        if question.startswith("Protect "):
            shown = question.removeprefix("Protect ").split(" as server ID ", 1)[0]
            # Names are shown escaped and quoted (``clients.display.escape``).
            name = json.loads(shown) if shown.startswith('"') else shown
            return name in self.protect
        return self.final

    @property
    def text(self) -> str:
        return "".join(self.output)


@dataclass(frozen=True)
class Launch:
    command: str
    args: list[str]
    env: dict[str, str]


def wrapped_entry(record: ProtectedRecord) -> Launch:
    """What the client starts for ``record``'s entry, read from the file as written."""
    body = parsed_entry(record.path, record.locator)
    command, args = body["command"], body.get("args", [])
    env = body.get("env", {})
    assert isinstance(command, str)
    assert isinstance(args, list)
    assert all(isinstance(arg, str) for arg in args)
    assert isinstance(env, dict)
    return Launch(command, [str(arg) for arg in args], {str(k): str(v) for k, v in env.items()})


def leaked(text: str, values: list[str]) -> list[str]:
    """The ``values`` found in ``text``, raw or JSON-escaped (backslashes doubled)."""
    found = []
    for value in values:
        escaped = json.dumps(value, ensure_ascii=False)[1:-1]
        if value in text or escaped in text:
            found.append(value)
    return found


def posix_mode_problems(root: Path) -> list[str]:
    """Paths under ``root`` that a group or other user may access (POSIX only)."""
    problems = []
    for directory, dirs, files in os.walk(root):
        for name in [*dirs, *files, ""]:
            path = Path(directory) / name if name else Path(directory)
            mode = path.lstat().st_mode & 0o777
            if mode & 0o077:
                problems.append(f"{path.relative_to(root.parent)}: {oct(mode)}")
    return sorted(set(problems))
