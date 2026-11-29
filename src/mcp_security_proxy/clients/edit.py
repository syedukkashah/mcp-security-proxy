"""Pure rules for wrapping an entry: the path rule, server IDs, already-wrapped detection.

- **Path rule** (Phase 5 plan 4.3 and 4.4, ADR-0016 decision 3): user and local entries start
  the proxy by absolute path and pass an absolute ``--policy``; project entries start the bare
  ``mcp-security-proxy`` and pass no ``--policy``, so no machine path reaches version control.
- **Server IDs** (plan 4.5, decision 4): the client's name when it is a valid server ID,
  otherwise a sanitised form; an ID already used for the same fingerprint is reused, another
  fingerprint gets a client suffix, then ``-2``, ``-3``. The client-side name never changes.
- **Already wrapped** (plan 4.10, decision 10): an entry that already starts the proxy is never
  wrapped again.

Nothing here reads or writes a file. The adapters' ``wrap`` and ``unwrap`` build on the tree
helpers at the end of this module.
"""

from __future__ import annotations

import copy
import datetime
import re
from collections.abc import Mapping, MutableMapping, Sequence
from pathlib import PurePosixPath, PureWindowsPath

from pydantic import JsonValue

from mcp_security_proxy.clients._jsonconfig import is_wrapped, json_style, serialise_json
from mcp_security_proxy.clients.locations import OsFamily
from mcp_security_proxy.clients.model import (
    READ_ONLY_SCOPES,
    ClientId,
    ConfigDocument,
    EntryState,
    ProtectedRecord,
    Scope,
    ServerEntry,
    Transport,
    WrapSpec,
    entry_digest,
    wrapped_invocation,
)
from mcp_security_proxy.core.identifiers import SERVER_ID_PATTERN

__all__ = [
    "CLIENT_SUFFIXES",
    "PROXY_NAME",
    "WrapRefused",
    "check_entry",
    "check_record",
    "check_spec",
    "current_entry_digest",
    "derive_server_id",
    "entry_body",
    "find_body",
    "is_already_wrapped",
    "sanitise_server_id",
    "separator_tail",
    "set_command_args",
    "unwrap_json",
    "wrap_json",
]

PROXY_NAME = "mcp-security-proxy"

# Added to a derived ID whose name is taken by another upstream (plan 4.5). Claude Desktop gets
# its own suffix so it does not compete with Claude Code for ``-claude``.
CLIENT_SUFFIXES: Mapping[ClientId, str] = {
    ClientId.CLAUDE_CODE: "claude",
    ClientId.CLAUDE_DESKTOP: "claude-desktop",
    ClientId.CODEX: "codex",
    ClientId.GEMINI: "gemini",
}

_MAX_ID = 64
_INVALID = re.compile(r"[^A-Za-z0-9._-]")
_LEADING = re.compile(r"^[^A-Za-z0-9]+")
_FALLBACK_ID = "server"
_MAX_COUNTER = 10_000


class WrapRefused(ValueError):
    """A wrap or unwrap that would break a rule. Messages never contain file contents."""


# --- the path rule -------------------------------------------------------------------------------


def _is_absolute(value: str, os_family: OsFamily) -> bool:
    if os_family is OsFamily.WINDOWS:
        return PureWindowsPath(value).is_absolute()
    return PurePosixPath(value).is_absolute()


def check_spec(scope: Scope, spec: WrapSpec, os_family: OsFamily) -> None:
    """Raise ``WrapRefused`` unless ``spec`` follows the path rule for ``scope``.

    The proxy command must name the proxy itself (so the result is recognised as wrapped,
    decision 10): the bare ``mcp-security-proxy`` in project files, an absolute path to it in
    user and local files, where an absolute ``--policy`` is required as well.
    """
    if scope in READ_ONLY_SCOPES:
        raise WrapRefused(f"scope {scope.value} is never written")
    command = spec.proxy_command
    if not is_wrapped(command, ("run",)):
        raise WrapRefused("the proxy command must start mcp-security-proxy itself")
    if scope is Scope.PROJECT:
        if command != PROXY_NAME:
            raise WrapRefused("a project file must name the proxy by its bare name")
        if spec.policy is not None:
            raise WrapRefused("a project file must not pass --policy")
        return
    if not _is_absolute(command, os_family):
        raise WrapRefused(f"a {scope.value} file must name the proxy by absolute path")
    if spec.policy is None:
        raise WrapRefused(f"a {scope.value} file must pass an absolute --policy")


# --- server IDs ----------------------------------------------------------------------------------


def sanitise_server_id(name: str) -> str:
    """``name`` as a valid server ID: invalid characters become ``-``, leading non-alphanumerics
    are stripped, the result is cut to 64 characters. A name with nothing usable gives
    ``server``."""
    if SERVER_ID_PATTERN.fullmatch(name):
        return name
    candidate = _LEADING.sub("", _INVALID.sub("-", name))[:_MAX_ID]
    return candidate or _FALLBACK_ID


def _with_suffix(base: str, suffix: str) -> str:
    return f"{base[: _MAX_ID - len(suffix) - 1]}-{suffix}"


def derive_server_id(
    name: str, upstream_fingerprint: str, client: ClientId, taken: Mapping[str, str]
) -> str:
    """The server ID for an entry named ``name`` whose upstream has ``upstream_fingerprint``.

    ``taken`` maps every ID already in use (state records and IDs planned earlier in this run)
    to its upstream's fingerprint. An ID is reused only for the same fingerprint, so every ID
    names exactly one upstream.
    """
    base = sanitise_server_id(name)
    suffix = CLIENT_SUFFIXES[client]
    candidates = [base, _with_suffix(base, suffix)]
    for candidate in candidates:
        if taken.get(candidate, upstream_fingerprint) == upstream_fingerprint:
            return candidate
    stem = candidates[1]
    for counter in range(2, _MAX_COUNTER):
        candidate = _with_suffix(stem, str(counter))
        if taken.get(candidate, upstream_fingerprint) == upstream_fingerprint:
            return candidate
    raise WrapRefused("no free server ID")


# --- entries -------------------------------------------------------------------------------------


def is_already_wrapped(entry: ServerEntry) -> bool:
    """Whether ``entry`` already starts the proxy (bare, path, ``.exe``, ``uvx``, ``python -m``)."""
    return entry.command is not None and is_wrapped(entry.command, entry.args)


def check_entry(document: ConfigDocument, entry: ServerEntry) -> None:
    """Raise ``WrapRefused`` unless ``entry`` is an unprotected stdio entry ``document`` can take.

    Checks the document's own copy of the entry too, so a document resolved after ``entry`` was
    taken (or before) cannot slip a not-supported entry through.
    """
    if not document.location.writable:
        raise WrapRefused(f"scope {document.location.scope.value} is never written")
    if document.problem is not None:
        raise WrapRefused(f"the file is {document.problem.value}; it is never written")
    if entry.client is not document.location.client or entry.path != document.location.path:
        raise WrapRefused("the entry belongs to another file")
    own = next((e for e in document.entries if e.locator == entry.locator), None)
    if own is None:
        raise WrapRefused("the entry is not in this file")
    for candidate in (entry, own):
        if candidate.transport is not Transport.STDIO or candidate.command is None:
            raise WrapRefused("only stdio entries are wrapped")
        if candidate.state is not EntryState.UNPROTECTED or is_already_wrapped(candidate):
            raise WrapRefused(f"the entry is {candidate.state.value}, not unprotected")
    if own.fingerprint != entry.fingerprint:
        raise WrapRefused("the entry changed since it was listed")


def check_record(document: ConfigDocument, record: ProtectedRecord) -> None:
    """Raise ``WrapRefused`` unless ``record`` describes an entry ``document`` can restore."""
    if not document.location.writable:
        raise WrapRefused(f"scope {document.location.scope.value} is never written")
    if document.problem is not None:
        raise WrapRefused(f"the file is {document.problem.value}; it is never written")
    location = document.location
    if (record.client, record.scope, record.path) != (
        location.client,
        location.scope,
        location.path,
    ):
        raise WrapRefused("the record belongs to another file")


# --- trees ---------------------------------------------------------------------------------------


def _plain(value: object) -> JsonValue:
    """A tree value as plain JSON data: ``tomlkit`` items unwrapped, TOML dates as ISO text."""
    unwrap = getattr(value, "unwrap", None)
    if callable(unwrap):
        value = unwrap()
    if isinstance(value, (datetime.date, datetime.time)):
        return value.isoformat()
    if isinstance(value, Mapping):
        return {str(key): _plain(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_plain(item) for item in value]
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    raise TypeError("unsupported value in a configuration tree")


def find_body(data: object, locator: Sequence[str]) -> MutableMapping[str, object] | None:
    """The entry table at ``locator`` in a parsed tree, or ``None`` if it is missing."""
    node = data
    for key in locator:
        if not isinstance(node, Mapping) or key not in node:
            return None
        node = node[key]
    return node if isinstance(node, MutableMapping) else None


def entry_body(document: ConfigDocument, locator: Sequence[str]) -> dict[str, JsonValue] | None:
    """The entry at ``locator`` as plain JSON data (key order kept), ``None`` if it is gone.

    This is what a ``ProtectedRecord`` stores as ``original_entry``.
    """
    body = find_body(document.data, locator)
    if body is None:
        return None
    plain = _plain(body)
    return plain if isinstance(plain, dict) else None


def current_entry_digest(document: ConfigDocument, locator: Sequence[str]) -> str | None:
    """``entry_digest`` of the entry now at ``locator``, or ``None`` if it is gone.

    Used for ``ProtectedRecord.wrapped_digest`` (on the document re-read after the write) and by
    the restore planner to tell whether the user edited a wrapped entry (decision 9).
    """
    body = entry_body(document, locator)
    return None if body is None else entry_digest(body)


def set_command_args(
    body: MutableMapping[str, object],
    command: object,
    args: object,
    *,
    has_command: bool = True,
    has_args: bool = True,
) -> None:
    """Replace ``command`` and ``args`` in ``body`` in place; other keys keep their order.

    A missing ``args`` is inserted right after ``command`` (so removing it again restores the
    original order). ``has_command``/``has_args`` false removes the key instead.
    """
    if not has_command:
        body.pop("command", None)
    if not has_args:
        body.pop("args", None)
    if has_command:
        body["command"] = command
    if not has_args:
        return
    if "args" in body or "command" not in body:
        body["args"] = args
        return
    # Insert after ``command``: move the keys that follow it behind the new ``args``.
    keys = list(body.keys())
    after = keys[keys.index("command") + 1 :]
    moved = [(key, body.pop(key)) for key in after]
    body["args"] = args
    for key, value in moved:
        body[key] = value


def separator_tail(args: Sequence[object]) -> list[object] | None:
    """The items after the first ``--`` of a wrapped entry's args, or ``None`` without one."""
    for index, item in enumerate(args):
        if item == "--":
            return list(args[index + 1 :])
    return None


# --- JSON editors (Claude Code, Claude Desktop, Gemini CLI) --------------------------------------


def _json_tree(document: ConfigDocument) -> dict[str, object]:
    if not isinstance(document.data, dict):
        raise WrapRefused("the file has no parsed tree")
    tree: dict[str, object] = copy.deepcopy(document.data)
    return tree


def wrap_json(
    document: ConfigDocument, entry: ServerEntry, spec: WrapSpec, os_family: OsFamily
) -> bytes:
    """The bytes of a JSON ``document`` with ``entry`` wrapped per ``spec``.

    Only ``command`` and ``args`` change; the file keeps its BOM, newline style and trailing
    newline (``JsonStyle``), and every other key keeps its value and place.
    """
    check_entry(document, entry)
    check_spec(document.location.scope, spec, os_family)
    if entry.command is None:  # check_entry refuses this already
        raise WrapRefused("only stdio entries are wrapped")
    tree = _json_tree(document)
    body = find_body(tree, entry.locator)
    if body is None:
        raise WrapRefused("the entry is not in this file")
    command, args = wrapped_invocation(spec, entry.command, entry.args)
    set_command_args(body, command, list(args))
    return serialise_json(tree, json_style(document.raw))


def unwrap_json(document: ConfigDocument, record: ProtectedRecord) -> bytes:
    """The bytes of a JSON ``document`` with ``record``'s entry restored.

    ``command`` and ``args`` are put back exactly as in ``record.original_entry``, including
    their absence; nothing else changes.
    """
    check_record(document, record)
    tree = _json_tree(document)
    body = find_body(tree, record.locator)
    if body is None:
        raise WrapRefused("the entry is no longer in this file")
    original = record.original_entry
    set_command_args(
        body,
        copy.deepcopy(original.get("command")),
        copy.deepcopy(original.get("args")),
        has_command="command" in original,
        has_args="args" in original,
    )
    return serialise_json(tree, json_style(document.raw))
