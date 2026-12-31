"""Shared helpers for the flow tests (``test_flow_*.py``, ``test_ui.py``); holds no tests.

Every context points the clients at a test root only: the environment comes from the fixture
builders, ``PROGRAMDATA``/``ProgramFiles`` point into the root, and ``Rooted`` drops any location
outside it (the fixed managed and system defaults such as ``/etc/claude-code``), so no flow test
can read a real configuration even on a machine that has one.
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path

from file_snapshots import snapshot as snapshot

from mcp_security_proxy import cli
from mcp_security_proxy.clients.claude_code import ClaudeCodeAdapter
from mcp_security_proxy.clients.claude_desktop import ClaudeDesktopAdapter
from mcp_security_proxy.clients.codex import CodexAdapter
from mcp_security_proxy.clients.flow import FlowContext
from mcp_security_proxy.clients.gemini import GeminiAdapter
from mcp_security_proxy.clients.locations import OsFamily, current_os_family
from mcp_security_proxy.clients.model import (
    ClientAdapter,
    ClientId,
    ConfigDocument,
    ConfigLocation,
    ProtectedRecord,
    ServerEntry,
    WrapSpec,
)

TOOL_VERSION = "0.0.0-test"
# A credential of each kind the display must mask: env value, option value, URL user info.
ENV_SECRET = "env-secret-0f9a"  # noqa: S105 (a fake value the tests look for)
ARG_SECRET = "arg-secret-7c21"  # noqa: S105 (a fake value the tests look for)
URL_SECRET = "url-secret-55b3"  # noqa: S105 (a fake value the tests look for)
HOSTILE_NAME = "evil\x1b[2J\x1b]0;owned\x07name"


class Rooted:
    """An adapter that never names a location outside ``root``."""

    def __init__(self, adapter: ClientAdapter, root: Path) -> None:
        self._adapter = adapter
        self._root = root

    @property
    def client(self) -> ClientId:
        return self._adapter.client

    def locations(self, env: Mapping[str, str], project: Path | None) -> list[ConfigLocation]:
        return [
            location
            for location in self._adapter.locations(env, project)
            if location.path.is_relative_to(self._root)
        ]

    def read(self, location: ConfigLocation) -> ConfigDocument:
        assert location.path.is_relative_to(self._root)
        return self._adapter.read(location)

    def parse(self, location: ConfigLocation, raw: bytes) -> ConfigDocument:
        assert location.path.is_relative_to(self._root)
        return self._adapter.parse(location, raw)

    def wrap(self, document: ConfigDocument, entry: ServerEntry, spec: WrapSpec) -> bytes:
        return self._adapter.wrap(document, entry, spec)

    def unwrap(self, document: ConfigDocument, record: ProtectedRecord) -> bytes:
        return self._adapter.unwrap(document, record)

    def resolve(self, documents: Sequence[ConfigDocument]) -> list[ConfigDocument]:
        return self._adapter.resolve(documents)


def desktop_family() -> OsFamily:
    """Claude Desktop has no Linux location; macOS paths stand in for it off Windows."""
    family = current_os_family()
    return family if family is not OsFamily.LINUX else OsFamily.MACOS


class Clock:
    """A clock that moves one second per call, so backups order deterministically."""

    def __init__(self) -> None:
        self._now = datetime(2026, 11, 29, 10, 0, 0, tzinfo=UTC)

    def __call__(self) -> datetime:
        self._now += timedelta(seconds=1)
        return self._now


def make_context(
    root: Path,
    env: Mapping[str, str],
    project: Path,
    *,
    proxy: str | None = "",
) -> FlowContext:
    """A ``FlowContext`` over the fixture files under ``root``. ``proxy=""`` means the default."""
    family = current_os_family()
    environment = {
        **env,
        "PROGRAMDATA": str(root / "programdata"),
        "ProgramFiles": str(root / "programfiles"),
    }
    adapters: tuple[ClientAdapter, ...] = tuple(
        Rooted(adapter, root)
        for adapter in (
            ClaudeCodeAdapter(family),
            ClaudeDesktopAdapter(desktop_family()),
            CodexAdapter(family),
            GeminiAdapter(family),
        )
    )
    proxy_path = proxy_command(root) if proxy == "" else proxy
    return FlowContext(
        adapters=adapters,
        env=environment,
        project=project,
        data_root=root / "data" / "clients",
        policy_path=root / "config" / "policy.toml",
        find_proxy=lambda: proxy_path,
        policy=cli._client_hooks().policy,
        tool_version=TOOL_VERSION,
        os_family=family,
        now=Clock(),
    )


def proxy_command(root: Path) -> str:
    return str(root / "bin" / "mcp-security-proxy")


def entry(path: Path, *keys: str) -> object:
    """The JSON value at ``keys`` in the file at ``path``."""
    node: object = json.loads(path.read_text("utf-8"))
    for key in keys:
        assert isinstance(node, dict)
        node = node[key]
    return node
