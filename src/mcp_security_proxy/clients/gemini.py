"""Gemini CLI: user, project and system ``settings.json`` (ADR-0016; Gemini CLI never run).

Gemini CLI reads its settings with comments allowed (kickoff spike row 10). A file with
comments is listed but ``not_round_trippable``, because the strict writer would drop them
(owner decision D3). System settings and system defaults are listed, never written.

``mcpServers`` is shallow-merged by name. Precedence, highest first: system settings, project
(workspace), user, system defaults. That order is from the Gemini CLI documentation and not
checked against its source.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from pathlib import Path

from mcp_security_proxy.clients import locations as loc
from mcp_security_proxy.clients._jsonconfig import (
    mark_shadowed,
    parse_json_document,
    top_level_servers,
)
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

__all__ = ["GeminiAdapter"]

_DEFAULTS_NAME = "system-defaults.json"


class GeminiAdapter:
    def __init__(self, os_family: loc.OsFamily | None = None) -> None:
        self._os = os_family or loc.current_os_family()
        # System-defaults paths named by ``locations``, so ``resolve`` can tell the two system
        # files apart (both have scope ``system``).
        self._defaults: set[Path] = set()

    @property
    def client(self) -> ClientId:
        return ClientId.GEMINI

    def locations(self, env: Mapping[str, str], project: Path | None) -> list[ConfigLocation]:
        project = loc.project_root(project)
        user_file = loc.gemini_user_file(env, self._os)
        found: list[ConfigLocation] = []
        if project is not None:
            project_file = loc.gemini_project_file(project)
            # Gemini CLI ignores workspace settings when the workspace is the home directory.
            if project_file != user_file:
                found.append(
                    ConfigLocation(
                        client=self.client,
                        scope=Scope.PROJECT,
                        path=project_file,
                        project_root=project,
                        writable=True,
                    )
                )
        if user_file is not None:
            found.append(
                ConfigLocation(client=self.client, scope=Scope.USER, path=user_file, writable=True)
            )
        defaults = loc.gemini_system_defaults_file(env, self._os)
        for path in (loc.gemini_system_settings_file(env, self._os), defaults):
            if path is not None:
                found.append(
                    ConfigLocation(
                        client=self.client, scope=Scope.SYSTEM, path=path, writable=False
                    )
                )
        if defaults is not None:
            self._defaults.add(defaults)
        return found

    def read(self, location: ConfigLocation) -> ConfigDocument:
        if location.client is not self.client:
            raise ValueError("location belongs to another client")
        return self.parse(location, location.path.read_bytes())

    def parse(self, location: ConfigLocation, raw: bytes) -> ConfigDocument:
        if location.client is not self.client:
            raise ValueError("location belongs to another client")
        return parse_json_document(
            self.client, location, raw, top_level_servers, allow_comments=True
        )

    def _rank(self, document: ConfigDocument) -> int:
        location = document.location
        if location.scope is Scope.SYSTEM:
            if location.path in self._defaults or location.path.name == _DEFAULTS_NAME:
                return 3
            return 0
        return 1 if location.scope is Scope.PROJECT else 2

    def resolve(self, documents: Sequence[ConfigDocument]) -> list[ConfigDocument]:
        return mark_shadowed(documents, self._rank)

    def wrap(self, document: ConfigDocument, entry: ServerEntry, spec: WrapSpec) -> bytes:
        self._check(document)
        return wrap_json(document, entry, spec, self._os)

    def unwrap(self, document: ConfigDocument, record: ProtectedRecord) -> bytes:
        self._check(document)
        return unwrap_json(document, record)

    def _check(self, document: ConfigDocument) -> None:
        if document.location.client is not self.client:
            raise WrapRefused("the file belongs to another client")
