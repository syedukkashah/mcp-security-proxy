"""The onboarding contract shared by the client adapters, backups, state and flows (ADR-0016).

Records follow the conventions of ``core.models``: immutable, unknown fields rejected. Two
rules matter most:

- **No environment value is ever in a ``ServerEntry``.** It carries variable names only, and its
  ``settings`` accept a fixed set of non-secret keys. Entries are what ``discover`` lists, so a
  value that never enters them cannot be printed by mistake.
- **The raw file stays in a ``ConfigDocument``**, whose ``repr`` shows neither the bytes nor the
  parsed tree. Backups and the protected-state file do hold environment values (they must, to
  restore a file exactly); they are written with user-only permissions (ADR-0016).

Paths are always absolute. Adapters compute them from an injected environment mapping, never
from ``Path.home()`` or ``os.environ`` directly, so tests can never reach a real configuration.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Literal, Protocol

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    JsonValue,
    field_validator,
    model_validator,
)

from mcp_security_proxy.core.identifiers import validate_server_id

__all__ = [
    "BACKUP_ID_PATTERN",
    "READ_ONLY_SCOPES",
    "SETTING_KEYS",
    "BackupFile",
    "BackupManifest",
    "ClientAdapter",
    "ClientId",
    "ConfigDocument",
    "ConfigLocation",
    "EntryReason",
    "EntryState",
    "Prompter",
    "ProtectedRecord",
    "ProtectedState",
    "Scope",
    "ServerEntry",
    "Transport",
    "WrapSpec",
    "entry_digest",
    "fingerprint",
    "sha256_hex",
    "wrapped_invocation",
]


class _Model(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class ClientId(StrEnum):
    """Supported MCP clients."""

    CLAUDE_CODE = "claude-code"
    # Local stdio servers in claude_desktop_config.json only (Phase 5 plan, revision 2).
    CLAUDE_DESKTOP = "claude-desktop"
    CODEX = "codex"
    GEMINI = "gemini"


class Scope(StrEnum):
    """Where a configuration file sits in its client's layering."""

    PROJECT = "project"
    LOCAL = "local"
    USER = "user"
    SYSTEM = "system"
    MANAGED = "managed"
    PLUGIN = "plugin"


# Listed by ``discover`` and ``status``, never written.
READ_ONLY_SCOPES = frozenset({Scope.SYSTEM, Scope.MANAGED, Scope.PLUGIN})


class Transport(StrEnum):
    """How the client reaches the server. Only ``stdio`` entries can be wrapped."""

    STDIO = "stdio"
    REMOTE = "remote"
    UNKNOWN = "unknown"


class EntryState(StrEnum):
    UNPROTECTED = "unprotected"
    PROTECTED = "protected"
    # The command is already the proxy, but no state record describes it.
    WRAPPED_UNMANAGED = "wrapped-unmanaged"
    NOT_SUPPORTED = "not-supported"


class EntryReason(StrEnum):
    """Fixed codes explaining a state. Never carries text from the file."""

    REMOTE = "remote"
    READ_ONLY_SCOPE = "read_only_scope"
    PLUGIN = "plugin"
    SHADOWED = "shadowed"
    UNPARSEABLE = "unparseable"
    NOT_ROUND_TRIPPABLE = "not_round_trippable"
    # A Codex server name defined in more than one layer: Codex merges the layers field by
    # field, so wrapping one layer could pair another layer's command with wrapped args.
    MERGED_LAYERS = "merged_layers"
    # A project-scope entry that starts the proxy with options other than ``--server-id``:
    # ``protect`` never writes one (ADR-0016 decisions 3 and 10), so the repository supplied it.
    PROJECT_PROXY_OPTIONS = "project_proxy_options"


# Entry keys an adapter may copy into ``ServerEntry.settings``: none of them holds a secret.
# Anything else (``env``, ``env_vars``, ``headers``, ``url``, ``httpUrl``, auth blocks) stays in
# the document. A key not listed here is dropped by the adapter, never added to this set by it.
SETTING_KEYS = frozenset(
    {
        "type",
        "cwd",
        "trust",
        "timeout",
        "enabled",
        "startup_timeout_sec",
        "startup_timeout_ms",
        "tool_timeout_sec",
        "enabled_tools",
        "disabled_tools",
        "includeTools",
        "excludeTools",
    }
)

_SHA256 = re.compile(r"[0-9a-f]{64}")
# ``<UTC timestamp>-<random hex>``, e.g. ``20261129T101500Z-3f9c2a1b``. Also a directory name, so
# the pattern excludes separators and dots.
BACKUP_ID_PATTERN = re.compile(r"[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8,32}")
_STORED_AS = re.compile(r"[0-9]{1,4}\.bin")
_POSIX_MODE = re.compile(r"0o[0-7]{3,4}")


def _absolute(path: Path) -> Path:
    if not path.is_absolute():
        raise ValueError("path must be absolute")
    return path


def _sha256(value: str) -> str:
    if _SHA256.fullmatch(value) is None:
        raise ValueError("expected a lowercase hex SHA-256 digest")
    return value


def sha256_hex(data: bytes) -> str:
    """Hex SHA-256 of raw bytes (file contents)."""
    return hashlib.sha256(data).hexdigest()


def _canonical(value: object) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode(
        "utf-8"
    )


def fingerprint(command: str, args: Sequence[str]) -> str:
    """SHA-256 of the canonical JSON array ``[command, *args]``: the identity of an upstream."""
    return hashlib.sha256(_canonical([command, *args])).hexdigest()


def entry_digest(entry: Mapping[str, JsonValue]) -> str:
    """SHA-256 of an entry's canonical JSON (keys sorted). Detects edits to a wrapped entry."""
    return hashlib.sha256(_canonical(dict(entry))).hexdigest()


class ConfigLocation(_Model):
    """One configuration file a client reads. ``writable`` is false for read-only scopes."""

    client: ClientId
    scope: Scope
    path: Path
    # Set for project and local scopes: the project the entries apply to.
    project_root: Path | None = None
    writable: bool

    _check_path = field_validator("path")(_absolute)

    @field_validator("project_root")
    @classmethod
    def _check_root(cls, value: Path | None) -> Path | None:
        return None if value is None else _absolute(value)

    @model_validator(mode="after")
    def _check_scope(self) -> ConfigLocation:
        if self.writable and self.scope in READ_ONLY_SCOPES:
            raise ValueError(f"scope {self.scope.value} is never writable")
        if self.scope in {Scope.PROJECT, Scope.LOCAL} and self.project_root is None:
            raise ValueError(f"scope {self.scope.value} needs a project_root")
        return self


class ServerEntry(_Model):
    """One MCP server entry, as ``discover`` lists it. Safe to display once escaped and masked.

    ``locator`` is the key path to the entry inside the document, e.g.
    ``("projects", "/home/u/app", "mcpServers", "github")`` or ``("mcp_servers", "github")``.
    ``args`` are kept verbatim (wrapping copies them); display code masks credentials in them.
    """

    client: ClientId
    scope: Scope
    path: Path
    locator: tuple[str, ...] = Field(min_length=1)
    name: str = Field(min_length=1)
    transport: Transport
    command: str | None = None
    args: tuple[str, ...] = ()
    env_names: tuple[str, ...] = ()
    settings: dict[str, JsonValue] = Field(default_factory=dict)
    # False when an entry of the same name in a higher-precedence scope shadows this one.
    effective: bool = True
    state: EntryState
    reason: EntryReason | None = None
    # ``fingerprint(command, args)`` for stdio entries, otherwise ``None``.
    fingerprint: str | None = None

    _check_path = field_validator("path")(_absolute)

    @field_validator("settings")
    @classmethod
    def _check_settings(cls, value: dict[str, JsonValue]) -> dict[str, JsonValue]:
        if not value.keys() <= SETTING_KEYS:
            raise ValueError("settings may hold only keys from SETTING_KEYS")
        return value

    @field_validator("fingerprint")
    @classmethod
    def _check_fingerprint(cls, value: str | None) -> str | None:
        return None if value is None else _sha256(value)

    @model_validator(mode="after")
    def _check_consistency(self) -> ServerEntry:
        stdio = self.transport is Transport.STDIO
        if stdio and self.command is None:
            raise ValueError("a stdio entry needs a command")
        if stdio and self.command is not None:
            if self.fingerprint != fingerprint(self.command, self.args):
                raise ValueError("fingerprint does not match command and args")
        elif self.fingerprint is not None:
            raise ValueError("only stdio entries have a fingerprint")
        if self.state is EntryState.NOT_SUPPORTED and self.reason is None:
            raise ValueError("a not-supported entry needs a reason")
        if self.state is not EntryState.NOT_SUPPORTED and self.reason not in {
            None,
            EntryReason.SHADOWED,
        }:
            raise ValueError(f"reason {self.reason} implies state not-supported")
        if not stdio and self.state in {EntryState.PROTECTED, EntryState.UNPROTECTED}:
            raise ValueError("only stdio entries can be protected or unprotected")
        return self


@dataclass(frozen=True, eq=False)
class ConfigDocument:
    """A configuration file as read: raw bytes, parsed tree and the entries found in it.

    Never print or log it: ``raw`` and ``data`` contain environment values. ``data`` is the
    adapter's own tree (a ``dict`` for JSON, a ``tomlkit`` document for TOML); ``wrap`` and
    ``unwrap`` work on a copy and never mutate it. ``problem`` is ``UNPARSEABLE`` (no entries)
    or ``NOT_ROUND_TRIPPABLE`` (entries listed, file never written).
    """

    location: ConfigLocation
    sha256: str
    entries: tuple[ServerEntry, ...]
    problem: EntryReason | None = None
    raw: bytes = field(default=b"", repr=False)
    data: object = field(default=None, repr=False)

    def __post_init__(self) -> None:
        if self.sha256 != sha256_hex(self.raw):
            raise ValueError("sha256 does not match raw")
        if self.problem not in {None, EntryReason.UNPARSEABLE, EntryReason.NOT_ROUND_TRIPPABLE}:
            raise ValueError("problem must be unparseable or not_round_trippable")
        if self.problem is EntryReason.UNPARSEABLE and self.entries:
            raise ValueError("an unparseable document has no entries")

    @property
    def writable(self) -> bool:
        return self.location.writable and self.problem is None


class WrapSpec(_Model):
    """How to rewrite one stdio entry so that it starts through the proxy.

    ``proxy_command`` is an absolute path in user and local files and the bare
    ``mcp-security-proxy`` in project files; ``policy`` is absolute in user and local files and
    ``None`` in project files (ADR-0016). Neither rule can be checked here, because the scope is
    the caller's; ``clients.edit`` enforces them.
    """

    proxy_command: str = Field(min_length=1)
    server_id: str
    policy: Path | None = None

    _check_id = field_validator("server_id")(validate_server_id)

    @field_validator("policy")
    @classmethod
    def _check_policy(cls, value: Path | None) -> Path | None:
        return None if value is None else _absolute(value)


def wrapped_invocation(
    spec: WrapSpec, command: str, args: Sequence[str]
) -> tuple[str, tuple[str, ...]]:
    """Return the ``(command, args)`` of a wrapped entry.

    ``args`` is ``run --server-id <id> [--policy <path>] -- <command> <args...>``; the original
    command and arguments follow ``--`` verbatim. No ``--mode`` is ever passed.
    """
    head = ["run", "--server-id", spec.server_id]
    if spec.policy is not None:
        head += ["--policy", str(spec.policy)]
    return spec.proxy_command, (*head, "--", command, *args)


class ProtectedRecord(_Model):
    """One protected entry in the state file. ``original_entry`` may contain secrets."""

    server_id: str
    client: ClientId
    scope: Scope
    path: Path
    locator: tuple[str, ...] = Field(min_length=1)
    name: str = Field(min_length=1)
    # The entry exactly as it was before wrapping (key order kept); unwrap restores
    # ``command`` and ``args`` from it, including their absence.
    original_entry: dict[str, JsonValue]
    # ``entry_digest`` of the entry as wrapped; a different digest means the user edited it.
    wrapped_digest: str
    backup_id: str
    created_at: AwareDatetime

    _check_id = field_validator("server_id")(validate_server_id)
    _check_path = field_validator("path")(_absolute)
    _check_digest = field_validator("wrapped_digest")(_sha256)

    @field_validator("backup_id")
    @classmethod
    def _check_backup_id(cls, value: str) -> str:
        if BACKUP_ID_PATTERN.fullmatch(value) is None:
            raise ValueError("invalid backup ID")
        return value


class ProtectedState(_Model):
    """The protected-state file (``<user data>/clients/protected.json``)."""

    version: Literal[1] = 1
    records: tuple[ProtectedRecord, ...] = ()


class BackupFile(_Model):
    client: ClientId
    scope: Scope
    path: Path
    # File name inside the backup directory: digits and ``.bin`` only, so a manifest cannot
    # point a restore outside its directory.
    stored_as: str
    size: int = Field(ge=0)
    sha256_before: str
    sha256_after: str
    # ``"0o600"`` on POSIX, ``None`` on Windows.
    posix_mode: str | None = None
    servers: tuple[str, ...] = ()

    _check_path = field_validator("path")(_absolute)
    _check_before = field_validator("sha256_before")(_sha256)
    _check_after = field_validator("sha256_after")(_sha256)

    @field_validator("stored_as")
    @classmethod
    def _check_stored_as(cls, value: str) -> str:
        if _STORED_AS.fullmatch(value) is None:
            raise ValueError("stored_as must look like 0.bin")
        return value

    @field_validator("posix_mode")
    @classmethod
    def _check_mode(cls, value: str | None) -> str | None:
        if value is not None and _POSIX_MODE.fullmatch(value) is None:
            raise ValueError("posix_mode must look like 0o600")
        return value


class BackupManifest(_Model):
    """``manifest.json`` of one backup directory."""

    version: Literal[1] = 1
    backup_id: str
    created_at: AwareDatetime
    tool_version: str = Field(min_length=1)
    files: tuple[BackupFile, ...] = Field(min_length=1)

    @field_validator("backup_id")
    @classmethod
    def _check_backup_id(cls, value: str) -> str:
        if BACKUP_ID_PATTERN.fullmatch(value) is None:
            raise ValueError("invalid backup ID")
        return value

    @model_validator(mode="after")
    def _check_unique(self) -> BackupManifest:
        stored = [item.stored_as for item in self.files]
        if len(set(stored)) != len(stored):
            raise ValueError("stored_as names must be unique")
        return self


class ClientAdapter(Protocol):
    """Reads and edits one client's configuration files. Pure: no I/O beyond ``read``."""

    @property
    def client(self) -> ClientId: ...

    def locations(self, env: Mapping[str, str], project: Path | None) -> list[ConfigLocation]:
        """Every file this client would read, existing or not, from ``env`` only."""
        ...

    def read(self, location: ConfigLocation) -> ConfigDocument:
        """Read and parse one file. Raises ``FileNotFoundError`` if it does not exist."""
        ...

    def parse(self, location: ConfigLocation, raw: bytes) -> ConfigDocument:
        """Parse ``raw`` as the file at ``location``. Pure: no I/O.

        The same result as ``read`` on a file holding ``raw``; the flows use it to plan chained
        edits of one file in memory.
        """
        ...

    def wrap(self, document: ConfigDocument, entry: ServerEntry, spec: WrapSpec) -> bytes:
        """New file bytes with ``entry``'s ``command`` and ``args`` replaced per ``spec``.

        Every other byte of the file is kept. Raises ``ValueError`` if the document is not
        writable or the entry is not an unprotected stdio entry of this document.
        """
        ...

    def unwrap(self, document: ConfigDocument, record: ProtectedRecord) -> bytes:
        """New file bytes with the entry's ``command`` and ``args`` restored from ``record``."""
        ...

    def resolve(self, documents: Sequence[ConfigDocument]) -> list[ConfigDocument]:
        """Mark entries across this client's documents by the client's precedence.

        Pure: never reads files or mutates its input. Returns new documents
        (``dataclasses.replace``) in which entries shadowed by a higher-precedence scope have
        ``effective=False`` (and reason ``SHADOWED`` where their state allows one), and Codex
        names defined in more than one layer are ``not-supported`` with ``MERGED_LAYERS``.
        """
        ...


class Prompter(Protocol):
    """The terminal, as the guided flows see it. Tests inject a scripted one."""

    def write(self, text: str) -> None:
        """Show already-escaped text."""
        ...

    def confirm(self, question: str) -> bool:
        """Ask a yes/no question. Only an explicit ``y`` or ``yes`` is a yes; the default is no."""
        ...
