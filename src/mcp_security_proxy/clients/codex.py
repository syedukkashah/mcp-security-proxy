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
from collections.abc import Mapping, MutableMapping, Sequence
from pathlib import Path

import tomlkit
from tomlkit.exceptions import TOMLKitError
from tomlkit.items import Array, InlineTable
from tomlkit.toml_document import TOMLDocument

from mcp_security_proxy.clients import locations as loc
from mcp_security_proxy.clients._jsonconfig import BOM, document_from
from mcp_security_proxy.clients.edit import (
    WrapRefused,
    check_entry,
    check_record,
    check_spec,
    find_body,
    separator_tail,
    set_command_args,
)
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
    wrapped_invocation,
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
        return self.parse(location, location.path.read_bytes())

    def parse(self, location: ConfigLocation, raw: bytes) -> ConfigDocument:
        if location.client is not self.client:
            raise ValueError("location belongs to another client")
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
        """Wrap ``entry`` in the ``tomlkit`` tree; comments, layout and string styles are kept.

        The original command item moves into ``args`` after ``--`` with its own quoting, and
        the new items are inserted in front of the existing array, so ``unwrap`` can take them
        out again and give back the original bytes.
        """
        self._check(document)
        check_entry(document, entry)
        check_spec(document.location.scope, spec, self._os)
        if entry.command is None:  # check_entry refuses this already
            raise WrapRefused("only stdio entries are wrapped")
        tree = _tree(document)
        body = _body(tree, entry.locator)
        command, args = wrapped_invocation(spec, entry.command, entry.args)
        head = list(args[: len(args) - len(entry.args) - 1])
        if "args" in body:
            array = body["args"]
            if not isinstance(array, Array):
                raise WrapRefused("the entry's args are not an array")
            single_line = "\n" not in array.as_string()
            count = len(array)
            for index, value in enumerate([*head, body["command"]]):
                array.insert(index, value)
            if single_line and count:
                # Re-insert the first original item so it gets the separator space the items
                # around it have; taking the head out again strips it (see unwrap).
                first = array[len(head) + 1]
                del array[len(head) + 1]
                array.insert(len(head) + 1, first)
        else:
            _add(tree, body, "args", [*head, entry.command])
        body["command"] = command
        return _finish(document, tree, entry.locator, command, list(args))

    def unwrap(self, document: ConfigDocument, record: ProtectedRecord) -> bytes:
        """Restore ``command`` and ``args`` from ``record.original_entry``, including absence.

        When the wrapped array still ends in the original command and arguments, the items in
        front are removed in place, which gives back the original bytes; otherwise the
        original values are assigned.
        """
        self._check(document)
        check_record(document, record)
        tree = _tree(document)
        body = _body(tree, record.locator)
        original = record.original_entry
        command, args = original.get("command"), original.get("args")
        array = body.get("args")
        tail = separator_tail(list(array)) if isinstance(array, Array) else None
        if (
            isinstance(array, Array)
            and isinstance(command, str)
            and tail is not None
            and tail == [command, *(args if isinstance(args, list) else [])]
        ):
            cut = len(array) - len(tail)
            command_item = array[cut]
            for _ in range(cut + 1):
                del array[0]
            body["command"] = command_item
            if "args" not in original:
                del body["args"]
        else:
            for key, value in (("command", command), ("args", args)):
                if key in original:
                    _add(tree, body, key, value)
                else:
                    body.pop(key, None)
        return _finish(
            document,
            tree,
            record.locator,
            command,
            args,
            has_command="command" in original,
            has_args="args" in original,
        )

    def _check(self, document: ConfigDocument) -> None:
        if document.location.client is not self.client:
            raise WrapRefused("the file belongs to another client")


def _tree(document: ConfigDocument) -> TOMLDocument:
    text = _decode(document.raw)
    if text is None:  # read() marks such a file unparseable, which check_entry refuses
        raise WrapRefused("the file is not UTF-8")
    return tomlkit.parse(text)


def _body(tree: TOMLDocument, locator: Sequence[str]) -> MutableMapping[str, object]:
    body = find_body(tree, locator)
    if body is None:
        raise WrapRefused("the entry is no longer in this file")
    return body


def _line_endings(text: str) -> frozenset[str]:
    """The line endings ``text`` uses: CRLF, bare LF, both or neither."""
    crlf = text.count("\r\n")
    found = {"\r\n"} if crlf else set()
    if text.count("\n") > crlf:
        found.add("\n")
    return frozenset(found)


def _add(tree: TOMLDocument, body: MutableMapping[str, object], key: str, value: object) -> None:
    """Set ``body[key]``; a new key's line ends like the file's lines (plan 4.8).

    ``tomlkit`` ends a new key's line with LF, which in a CRLF file would mix line endings.
    An existing key keeps its own line, and an inline table has no line ending of its own.
    """
    if key in body:
        body[key] = value
        return
    item = tomlkit.item(value)
    if _line_endings(tree.as_string()) == {"\r\n"} and not isinstance(body, InlineTable):
        item.trivia.trail = "\r\n"
    body[key] = item


def _finish(
    document: ConfigDocument,
    tree: TOMLDocument,
    locator: Sequence[str],
    command: object,
    args: object,
    *,
    has_command: bool = True,
    has_args: bool = True,
) -> bytes:
    """Serialise ``tree`` (BOM put back) and check it with ``tomllib``.

    The new file must parse to the old data with only the entry's ``command`` and ``args``
    changed, must round-trip through ``tomlkit`` (so it can be unwrapped later), and must not
    mix line endings where the old file used one style (plan 4.8).
    """
    text = tomlkit.dumps(tree)
    old_text = _decode(document.raw)
    if old_text is None:  # _tree refuses this already
        raise WrapRefused("the file is not UTF-8")
    old_endings = _line_endings(old_text)
    if len(old_endings) <= 1 and not _line_endings(text) <= (old_endings or {"\n"}):
        raise WrapRefused("the edited file would mix line endings")
    expected = tomllib.loads(old_text)
    target = find_body(expected, locator)
    if target is None:
        raise WrapRefused("the entry is no longer in this file")
    set_command_args(target, command, args, has_command=has_command, has_args=has_args)
    try:
        if tomllib.loads(text) != expected or tomlkit.dumps(tomlkit.parse(text)) != text:
            raise WrapRefused("the edited file would not hold exactly the intended change")
    except (ValueError, TOMLKitError):
        raise WrapRefused("the edited file would not parse") from None
    return (BOM if document.raw.startswith(BOM) else b"") + text.encode("utf-8")
