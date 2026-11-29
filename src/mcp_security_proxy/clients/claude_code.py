"""Claude Code: project ``.mcp.json``, local and user scopes in ``.claude.json`` (ADR-0016).

Local servers sit under ``projects["<project path, forward slashes>"].mcpServers`` of
``.claude.json``, user servers under its top-level ``mcpServers`` (Phase 5 plan, fact 13;
kickoff spike rows 1-2). Both scopes are separate documents over the same file. Precedence is
local, then project, then user; fields are not merged across scopes. Managed files are listed,
never written, and kept out of that ordering.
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

__all__ = ["ClaudeCodeAdapter", "project_key"]

_RANK = {Scope.LOCAL: 0, Scope.PROJECT: 1, Scope.USER: 2}


def project_key(project: Path) -> str:
    """The key Claude Code files a project under: its absolute path with forward slashes."""
    return project.as_posix()


def _find_project(projects: dict[str, object], key: str, os_family: loc.OsFamily) -> str | None:
    if key in projects:
        return key
    if os_family is not loc.OsFamily.WINDOWS:
        return None
    # Windows paths are case-insensitive; accept one unambiguous key in another case or with
    # backslashes.
    folded = key.casefold()
    matches = [k for k in projects if k.replace("\\", "/").casefold() == folded]
    return matches[0] if len(matches) == 1 else None


class ClaudeCodeAdapter:
    def __init__(self, os_family: loc.OsFamily | None = None) -> None:
        self._os = os_family or loc.current_os_family()

    @property
    def client(self) -> ClientId:
        return ClientId.CLAUDE_CODE

    def locations(self, env: Mapping[str, str], project: Path | None) -> list[ConfigLocation]:
        project = loc.project_root(project)
        found: list[ConfigLocation] = []
        user_file = loc.claude_code_user_file(env, self._os)
        if project is not None:
            found.append(
                self._location(Scope.PROJECT, loc.claude_code_project_file(project), project)
            )
            if user_file is not None:
                found.append(self._location(Scope.LOCAL, user_file, project))
        if user_file is not None:
            found.append(self._location(Scope.USER, user_file))
        found += [
            self._location(Scope.MANAGED, path)
            for path in loc.claude_code_managed_files(env, self._os)
        ]
        return found

    def _location(self, scope: Scope, path: Path, project: Path | None = None) -> ConfigLocation:
        return ConfigLocation(
            client=self.client,
            scope=scope,
            path=path,
            project_root=project,
            writable=scope in _RANK,
        )

    def read(self, location: ConfigLocation) -> ConfigDocument:
        if location.client is not self.client:
            raise ValueError("location belongs to another client")
        return self.parse(location, location.path.read_bytes())

    def parse(self, location: ConfigLocation, raw: bytes) -> ConfigDocument:
        if location.client is not self.client:
            raise ValueError("location belongs to another client")
        if location.scope is not Scope.LOCAL:
            return parse_json_document(self.client, location, raw, top_level_servers)
        if location.project_root is None:  # ConfigLocation already rejects this
            raise ValueError("a local location needs a project_root")
        key = project_key(location.project_root)

        def local_servers(data: dict[str, object]) -> tuple[tuple[str, ...], object] | None:
            projects = data.get("projects")
            if projects is None:
                return None
            if not isinstance(projects, dict):
                return ("projects",), projects
            found = _find_project(projects, key, self._os)
            if found is None:
                return None
            body = projects[found]
            if not isinstance(body, dict):
                return ("projects", found), body
            if "mcpServers" not in body:
                return None
            return ("projects", found, "mcpServers"), body["mcpServers"]

        return parse_json_document(self.client, location, raw, local_servers)

    def resolve(self, documents: Sequence[ConfigDocument]) -> list[ConfigDocument]:
        return mark_shadowed(documents, lambda document: _RANK.get(document.location.scope))

    def wrap(self, document: ConfigDocument, entry: ServerEntry, spec: WrapSpec) -> bytes:
        self._check(document)
        return wrap_json(document, entry, spec, self._os)

    def unwrap(self, document: ConfigDocument, record: ProtectedRecord) -> bytes:
        self._check(document)
        return unwrap_json(document, record)

    def _check(self, document: ConfigDocument) -> None:
        if document.location.client is not self.client:
            raise WrapRefused("the file belongs to another client")
