"""Fakes of the onboarding contract (``clients.model``) for the flow, backup and state tests.

The real adapters, backups and flows are built in parallel, so each is tested against these
first. ``FakeAdapter`` keeps files in memory, as JSON with a top-level ``mcpServers`` object;
``FakePrompter`` answers from a script and fails the test if asked more than scripted.

Named ``clients_fakes`` rather than ``fakes``: pytest's default import mode puts every test
directory on ``sys.path``, and ``tests/unit/fakes.py`` already exists.
"""

from __future__ import annotations

import copy
import json
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from mcp_security_proxy.clients.model import (
    ClientId,
    ConfigDocument,
    ConfigLocation,
    EntryReason,
    EntryState,
    ProtectedRecord,
    Scope,
    ServerEntry,
    Transport,
    WrapSpec,
    fingerprint,
    sha256_hex,
    wrapped_invocation,
)

PROXY_NAMES = frozenset({"mcp-security-proxy", "mcp-security-proxy.exe"})


def _is_proxy(command: str) -> bool:
    return Path(command).name in PROXY_NAMES


@dataclass
class FakeAdapter:
    """An in-memory client. ``files`` maps a path to its bytes; a missing key is a missing file.

    ``locations`` returns ``self.configured`` unchanged and records every ``env`` it was given,
    so a test can check that the caller passed the injected environment and nothing else.
    """

    client: ClientId = ClientId.CLAUDE_CODE
    configured: list[ConfigLocation] = field(default_factory=list)
    files: dict[Path, bytes] = field(default_factory=dict)
    seen_env: list[dict[str, str]] = field(default_factory=list)
    reads: list[Path] = field(default_factory=list)

    def locations(self, env: Mapping[str, str], project: Path | None) -> list[ConfigLocation]:
        self.seen_env.append(dict(env))
        return list(self.configured)

    def read(self, location: ConfigLocation) -> ConfigDocument:
        self.reads.append(location.path)
        if location.path not in self.files:
            raise FileNotFoundError(location.path)
        return self.parse(location, self.files[location.path])

    def parse(self, location: ConfigLocation, raw: bytes) -> ConfigDocument:
        try:
            data = json.loads(raw.decode("utf-8"))
            servers = data["mcpServers"]
            if not isinstance(servers, dict):
                raise TypeError
        except (UnicodeDecodeError, ValueError, KeyError, TypeError):
            return ConfigDocument(
                location=location,
                sha256=sha256_hex(raw),
                entries=(),
                problem=EntryReason.UNPARSEABLE,
                raw=raw,
            )
        entries = tuple(self._entry(location, name, body) for name, body in servers.items())
        return ConfigDocument(
            location=location, sha256=sha256_hex(raw), entries=entries, raw=raw, data=data
        )

    def _entry(self, location: ConfigLocation, name: str, body: dict[str, object]) -> ServerEntry:
        base = {
            "client": self.client,
            "scope": location.scope,
            "path": location.path,
            "locator": ("mcpServers", name),
            "name": name,
            "env_names": tuple(sorted(dict(body.get("env") or {}))),  # type: ignore[call-overload]
        }
        if "url" in body:
            return ServerEntry(
                **base,  # type: ignore[arg-type]
                transport=Transport.REMOTE,
                state=EntryState.NOT_SUPPORTED,
                reason=EntryReason.REMOTE,
            )
        command = str(body["command"])
        args = tuple(str(arg) for arg in body.get("args", ()))  # type: ignore[attr-defined]
        if not location.writable:
            state, reason = EntryState.NOT_SUPPORTED, EntryReason.READ_ONLY_SCOPE
        elif _is_proxy(command) and args[:1] == ("run",):
            state, reason = EntryState.WRAPPED_UNMANAGED, None
        else:
            state, reason = EntryState.UNPROTECTED, None
        return ServerEntry(
            **base,  # type: ignore[arg-type]
            transport=Transport.STDIO,
            command=command,
            args=args,
            state=state,
            reason=reason,
            fingerprint=fingerprint(command, args),
        )

    def wrap(self, document: ConfigDocument, entry: ServerEntry, spec: WrapSpec) -> bytes:
        if not document.writable:
            raise ValueError("document is not writable")
        if entry not in document.entries or entry.state is not EntryState.UNPROTECTED:
            raise ValueError("entry is not an unprotected entry of this document")
        assert entry.command is not None
        data = copy.deepcopy(document.data)
        assert isinstance(data, dict)
        command, args = wrapped_invocation(spec, entry.command, entry.args)
        body = data["mcpServers"][entry.name]
        body["command"] = command
        body["args"] = list(args)
        return _dump(data)

    def unwrap(self, document: ConfigDocument, record: ProtectedRecord) -> bytes:
        data = copy.deepcopy(document.data)
        assert isinstance(data, dict)
        body = data["mcpServers"][record.name]
        for key in ("command", "args"):
            if key in record.original_entry:
                body[key] = copy.deepcopy(record.original_entry[key])
            else:
                body.pop(key, None)
        return _dump(data)

    def resolve(self, documents: Sequence[ConfigDocument]) -> list[ConfigDocument]:
        return list(documents)


def _dump(data: object) -> bytes:
    return (json.dumps(data, indent=2) + "\n").encode("utf-8")


def fake_config(servers: Mapping[str, object]) -> bytes:
    """Bytes of a fake configuration file, in the format ``FakeAdapter`` writes back."""
    return _dump({"mcpServers": dict(servers)})


def fake_location(
    root: Path, name: str = "config.json", *, scope: Scope = Scope.USER, writable: bool = True
) -> ConfigLocation:
    project = root if scope in {Scope.PROJECT, Scope.LOCAL} else None
    return ConfigLocation(
        client=ClientId.CLAUDE_CODE,
        scope=scope,
        path=root / name,
        project_root=project,
        writable=writable,
    )


@dataclass
class FakePrompter:
    """Answers ``confirm`` from ``answers`` in order; records everything shown and asked."""

    answers: list[bool] = field(default_factory=list)
    output: list[str] = field(default_factory=list)
    questions: list[str] = field(default_factory=list)

    @classmethod
    def scripted(cls, answers: Iterable[bool]) -> FakePrompter:
        return cls(answers=list(answers))

    def write(self, text: str) -> None:
        self.output.append(text)

    def confirm(self, question: str) -> bool:
        self.questions.append(question)
        if not self.answers:
            raise AssertionError(f"unexpected question: {question!r}")
        return self.answers.pop(0)

    @property
    def text(self) -> str:
        return "".join(self.output)
