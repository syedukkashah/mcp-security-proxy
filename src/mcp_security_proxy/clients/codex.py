"""Codex CLI: ``config.toml`` in ``CODEX_HOME`` and in trusted projects (ADR-0016).

Codex reads ``<project>/.codex/config.toml`` only when the user file has
``[projects.'<native project path>'] trust_level = "trusted"`` (kickoff spike row 5), and
merges a server's fields across the two layers (row 6). A server name defined in both is
therefore ``not-supported (merged_layers)``: wrapping one layer could pair the other layer's
command with wrapped arguments (ADR-0016, decision 1).

Each file is checked with ``tomllib`` and kept as a ``tomlkit`` document, whose round trip of
the unchanged file must be byte-identical (decision 7). Codex profiles are not listed.
"""

from __future__ import annotations

import dataclasses
import tomllib
from collections.abc import Mapping, Sequence
from pathlib import Path

import tomlkit
from tomlkit.exceptions import TOMLKitError

from mcp_security_proxy.clients import locations as loc
from mcp_security_proxy.clients._jsonconfig import BOM, document_from
from mcp_security_proxy.clients.model import (
    ClientId,
    ConfigDocument,
    ConfigLocation,
    EntryReason,
    EntryState,
    ProtectedRecord,
    Scope,
    ServerEntry,
    WrapSpec,
)

__all__ = ["CodexAdapter"]


def _servers(data: dict[str, object]) -> tuple[tuple[str, ...], object] | None:
    return (("mcp_servers",), data["mcp_servers"]) if "mcp_servers" in data else None


def _decode(raw: bytes) -> str | None:
    body = raw[len(BOM) :] if raw.startswith(BOM) else raw
    try:
        return body.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _trusted(user_file: Path, project: Path, os_family: loc.OsFamily) -> bool:
    """Whether the user file marks ``project`` as trusted. Unreadable or invalid means no."""
    try:
        text = _decode(user_file.read_bytes())
        data = tomllib.loads(text) if text is not None else {}
    except (OSError, tomllib.TOMLDecodeError, RecursionError):
        return False
    projects = data.get("projects")
    if not isinstance(projects, dict):
        return False
    key = str(project)
    entry = projects.get(key)
    if entry is None and os_family is loc.OsFamily.WINDOWS:
        folded = key.casefold()
        matches = [v for k, v in projects.items() if k.casefold() == folded]
        entry = matches[0] if len(matches) == 1 else None
    return isinstance(entry, dict) and entry.get("trust_level") == "trusted"


class CodexAdapter:
    def __init__(self, os_family: loc.OsFamily | None = None) -> None:
        self._os = os_family or loc.current_os_family()

    @property
    def client(self) -> ClientId:
        return ClientId.CODEX

    def locations(self, env: Mapping[str, str], project: Path | None) -> list[ConfigLocation]:
        """The user file, and the project file when the user file trusts the project.

        Reads the user file (if present) to check that trust; opens nothing else.
        """
        project = loc.project_root(project)
        user_file = loc.codex_user_file(env, self._os)
        found: list[ConfigLocation] = []
        if project is not None and user_file is not None and _trusted(user_file, project, self._os):
            found.append(
                ConfigLocation(
                    client=self.client,
                    scope=Scope.PROJECT,
                    path=loc.codex_project_file(project),
                    project_root=project,
                    writable=True,
                )
            )
        if user_file is not None:
            found.append(
                ConfigLocation(client=self.client, scope=Scope.USER, path=user_file, writable=True)
            )
        return found

    def read(self, location: ConfigLocation) -> ConfigDocument:
        if location.client is not self.client:
            raise ValueError("location belongs to another client")
        raw = location.path.read_bytes()
        text = _decode(raw)
        try:
            if text is None:
                raise ValueError("not UTF-8")
            data = tomllib.loads(text)
            tree = tomlkit.parse(text)
        except (ValueError, TOMLKitError, RecursionError):
            # tomllib.TOMLDecodeError is a ValueError.
            return document_from(self.client, location, raw, None, None, _servers)
        problem = None if tomlkit.dumps(tree) == text else EntryReason.NOT_ROUND_TRIPPABLE
        return document_from(self.client, location, raw, data, problem, _servers, tree)

    def resolve(self, documents: Sequence[ConfigDocument]) -> list[ConfigDocument]:
        layers: dict[str, set[Scope]] = {}
        for document in documents:
            for entry in document.entries:
                layers.setdefault(entry.name, set()).add(document.location.scope)
        merged = {name for name, scopes in layers.items() if len(scopes) > 1}
        if not merged:
            return list(documents)
        return [
            dataclasses.replace(
                document,
                entries=tuple(
                    entry.model_copy(
                        update={
                            "state": EntryState.NOT_SUPPORTED,
                            "reason": EntryReason.MERGED_LAYERS,
                        }
                    )
                    if entry.name in merged
                    else entry
                    for entry in document.entries
                ),
            )
            for document in documents
        ]

    def wrap(self, document: ConfigDocument, entry: ServerEntry, spec: WrapSpec) -> bytes:
        raise NotImplementedError("wrapping Codex entries is planned, not implemented yet")

    def unwrap(self, document: ConfigDocument, record: ProtectedRecord) -> bytes:
        raise NotImplementedError("unwrapping Codex entries is planned, not implemented yet")
