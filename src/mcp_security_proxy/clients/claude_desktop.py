"""Claude Desktop: local stdio servers in ``claude_desktop_config.json`` (ADR-0016, note).

One user-scope file per installation, with the same entry shape as Claude Code (top-level
``mcpServers``). Remote connectors and desktop extensions are configured elsewhere and are not
listed here. Separate installations do not shadow each other.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from pathlib import Path

from mcp_security_proxy.clients import locations as loc
from mcp_security_proxy.clients._jsonconfig import parse_json_document, top_level_servers
from mcp_security_proxy.clients.edit import WrapRefused, unwrap_json, wrap_json
from mcp_security_proxy.clients.model import (
    ClientId,
    ConfigDocument,
    ConfigLocation,
    ProtectedRecord,
    Scope,
    ServerEntry,
    WrapSpec,
)

__all__ = ["ClaudeDesktopAdapter"]


class ClaudeDesktopAdapter:
    def __init__(self, os_family: loc.OsFamily | None = None) -> None:
        self._os = os_family or loc.current_os_family()

    @property
    def client(self) -> ClientId:
        return ClientId.CLAUDE_DESKTOP

    def locations(self, env: Mapping[str, str], project: Path | None) -> list[ConfigLocation]:
        loc.project_root(project)  # checked for consistency; Claude Desktop has no project scope
        return [
            ConfigLocation(client=self.client, scope=Scope.USER, path=path, writable=True)
            for path in loc.claude_desktop_files(env, self._os)
        ]

    def read(self, location: ConfigLocation) -> ConfigDocument:
        if location.client is not self.client:
            raise ValueError("location belongs to another client")
        return self.parse(location, location.path.read_bytes())

    def parse(self, location: ConfigLocation, raw: bytes) -> ConfigDocument:
        if location.client is not self.client:
            raise ValueError("location belongs to another client")
        return parse_json_document(self.client, location, raw, top_level_servers)

    def resolve(self, documents: Sequence[ConfigDocument]) -> list[ConfigDocument]:
        return list(documents)

    def wrap(self, document: ConfigDocument, entry: ServerEntry, spec: WrapSpec) -> bytes:
        self._check(document)
        return wrap_json(document, entry, spec, self._os)

    def unwrap(self, document: ConfigDocument, record: ProtectedRecord) -> bytes:
        self._check(document)
        return unwrap_json(document, record)

    def _check(self, document: ConfigDocument) -> None:
        if document.location.client is not self.client:
            raise WrapRefused("the file belongs to another client")
