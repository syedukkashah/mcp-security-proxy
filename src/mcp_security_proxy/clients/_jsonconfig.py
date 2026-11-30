"""Reading shared by the client adapters: strict JSON, round-trip check, entries (ADR-0016).

- JSON is parsed strictly: duplicate keys, ``NaN``/``Infinity`` and invalid UTF-8 make a file
  ``UNPARSEABLE``. A file whose unchanged tree does not re-serialise to the same bytes (2-space
  indent, non-ASCII unescaped, the file's own BOM, newline style and trailing newline) is
  ``NOT_ROUND_TRIPPABLE``: its entries are listed but it is never written (decision 7).
- Entries carry environment variable names only, and only the ``SETTING_KEYS`` settings
  (decision 6). Remote entries are ``not-supported (remote)`` (decision 1); an entry that already
  starts the proxy is ``wrapped-unmanaged`` (decision 10); whether it is protected is decided
  later, from the state file.

Never log or print a parsed tree: it holds environment values.
"""

from __future__ import annotations

import dataclasses
import json
import math
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass

from pydantic import JsonValue

from mcp_security_proxy.clients.model import (
    SETTING_KEYS,
    ClientId,
    ConfigDocument,
    ConfigLocation,
    EntryReason,
    EntryState,
    Scope,
    ServerEntry,
    Transport,
    fingerprint,
    sha256_hex,
)
from mcp_security_proxy.core.identifiers import SERVER_ID_PATTERN

BOM = b"\xef\xbb\xbf"

# Keys and ``type`` values that mean the client reaches the server over the network.
_REMOTE_KEYS = ("url", "httpUrl", "tcp")
_REMOTE_TYPES = frozenset({"http", "sse", "streamable-http", "streamable_http", "streamablehttp"})

_PROXY_NAMES = frozenset({"mcp-security-proxy", "mcp-security-proxy.exe"})
_UVX_NAMES = frozenset({"uvx", "uvx.exe"})
_PYTHON = re.compile(r"(?:python[0-9.]*|pythonw|py)(?:\.exe)?")
# The proxy's ``run`` options (``cli``), each taking a value. Output names an option by these
# fixed strings only, never by text from the file.
_RUN_OPTIONS = ("--server-id", "--policy", "--mode", "--events", "--pins", "--inspections")
OTHER_ARGUMENTS = "other arguments"
NO_SERVER_ID = "no valid --server-id"
NOT_BARE_COMMAND = "a command other than the bare mcp-security-proxy"
# The only command ``protect`` writes in a project file (ADR-0016 decision 3).
_BARE_PROXY = "mcp-security-proxy"


class _DuplicateKeyError(ValueError):
    pass


def _no_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise _DuplicateKeyError("duplicate key")
        result[key] = value
    return result


def _no_constants(name: str) -> object:
    raise ValueError(f"non-standard JSON constant {name}")


def _strict_loads(text: str) -> object:
    return json.loads(text, object_pairs_hook=_no_duplicates, parse_constant=_no_constants)


@dataclass(frozen=True)
class JsonStyle:
    """The byte-level layout a JSON file is written back in."""

    bom: bool
    crlf: bool
    trailing_newline: bool


def json_style(raw: bytes) -> JsonStyle:
    body = raw[len(BOM) :] if raw.startswith(BOM) else raw
    return JsonStyle(
        bom=raw.startswith(BOM), crlf=b"\r\n" in body, trailing_newline=body.endswith(b"\n")
    )


def serialise_json(data: object, style: JsonStyle) -> bytes:
    """``data`` as the clients write it (spike row 2), in ``style``.

    JSON strings cannot hold a raw line feed, so every ``\\n`` in the output is structural.
    """
    text = json.dumps(data, indent=2, ensure_ascii=False, allow_nan=False)
    if style.trailing_newline:
        text += "\n"
    if style.crlf:
        text = text.replace("\n", "\r\n")
    return (BOM if style.bom else b"") + text.encode("utf-8")


def strip_json_comments(text: str) -> tuple[str, bool]:
    """Remove ``//`` and ``/* */`` comments outside strings (JSONC, as Gemini CLI reads it).

    Returns the text and whether a comment was found. Comments become spaces (line feeds are
    kept) so positions in error messages still match. Raises ``ValueError`` on an unterminated
    block comment.
    """
    out: list[str] = []
    found = False
    i, n = 0, len(text)
    in_string = False
    while i < n:
        ch = text[i]
        if in_string:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_string = False
            i += 1
            continue
        if ch == '"':
            in_string = True
            out.append(ch)
            i += 1
        elif text.startswith("//", i):
            found = True
            end = text.find("\n", i)
            end = n if end == -1 else end
            out.append(" " * (end - i))
            i = end
        elif text.startswith("/*", i):
            found = True
            end = text.find("*/", i + 2)
            if end == -1:
                raise ValueError("unterminated block comment")
            out.append("".join("\n" if c == "\n" else " " for c in text[i : end + 2]))
            i = end + 2
        else:
            out.append(ch)
            i += 1
    return "".join(out), found


@dataclass(frozen=True)
class ParsedJson:
    """A parsed top-level JSON object, or ``data=None`` with problem ``UNPARSEABLE``."""

    data: dict[str, object] | None
    problem: EntryReason | None


_UNPARSEABLE = ParsedJson(None, EntryReason.UNPARSEABLE)


def parse_json(raw: bytes, *, allow_comments: bool = False) -> ParsedJson:
    """Parse ``raw`` strictly and check that it round-trips byte for byte.

    With ``allow_comments`` a file with comments is parsed without them and is
    ``NOT_ROUND_TRIPPABLE``: writing it would drop the comments.
    """
    body = raw[len(BOM) :] if raw.startswith(BOM) else raw
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError:
        return _UNPARSEABLE
    commented = False
    try:
        data = _strict_loads(text)
    except _DuplicateKeyError:
        return _UNPARSEABLE
    except (ValueError, RecursionError):
        if not allow_comments:
            return _UNPARSEABLE
        try:
            stripped, commented = strip_json_comments(text)
            if not commented:
                return _UNPARSEABLE
            data = _strict_loads(stripped)
        except (ValueError, RecursionError):
            return _UNPARSEABLE
    if not isinstance(data, dict):
        return _UNPARSEABLE
    if commented:
        return ParsedJson(data, EntryReason.NOT_ROUND_TRIPPABLE)
    try:
        same = serialise_json(data, json_style(raw)) == raw
    except (ValueError, UnicodeEncodeError, RecursionError):
        same = False
    return ParsedJson(data, None if same else EntryReason.NOT_ROUND_TRIPPABLE)


# --- entries -------------------------------------------------------------------------------------


def _run_prefix(command: str) -> tuple[str, ...] | None:
    """The arguments before the proxy's own when ``command`` launches it, else ``None``."""
    base = re.split(r"[\\/]", command)[-1].casefold()
    if base in _PROXY_NAMES:
        return ("run",)
    if base in _UVX_NAMES:
        return ("mcp-security-proxy", "run")
    if _PYTHON.fullmatch(base):
        return ("-m", "mcp_security_proxy", "run")
    return None


def is_wrapped(command: str, args: Sequence[str]) -> bool:
    """Whether ``command`` and ``args`` already start ``mcp-security-proxy run`` (decision 10).

    Forms: the bare name or any path to it (with or without ``.exe``),
    ``uvx mcp-security-proxy run`` and ``python -m mcp_security_proxy run``.
    """
    prefix = _run_prefix(command)
    return prefix is not None and tuple(args[: len(prefix)]) == prefix


def proxy_options(command: str, args: Sequence[str]) -> tuple[str, ...]:
    """What a wrapped entry passes to ``run`` before ``--`` besides ``--server-id <valid ID>``.

    Empty when the entry is not wrapped or passes exactly ``--server-id <valid ID>``, the only
    form ``protect`` writes in a project file (ADR-0016 decision 3). Otherwise the option names
    found, as fixed strings (``_RUN_OPTIONS``, ``OTHER_ARGUMENTS``, ``NO_SERVER_ID``), never a
    value or other text from the file.
    """
    prefix = _run_prefix(command)
    if prefix is None or tuple(args[: len(prefix)]) != prefix:
        return ()
    head = list(args[len(prefix) :])
    if "--" in head:
        head = head[: head.index("--")]
    valid_id = (
        len(head) >= 2
        and head[0] == "--server-id"
        and SERVER_ID_PATTERN.fullmatch(head[1]) is not None
    )
    rest = head[2:] if valid_id else head
    names = [] if valid_id else [NO_SERVER_ID]
    index = 0
    while index < len(rest):
        option, equals, _value = rest[index].partition("=")
        if option in _RUN_OPTIONS:
            names.append(option)
            index += 1 if equals else 2
        else:
            names.append(OTHER_ARGUMENTS)
            index += 1
    return tuple(dict.fromkeys(names))


def project_wrap_problems(command: str, args: Sequence[str]) -> tuple[str, ...]:
    """How a wrapped entry differs from the form ``protect`` writes in a project file.

    That form is the bare ``mcp-security-proxy`` (no path, ``.exe``, ``uvx`` or ``python -m``)
    with exactly ``run --server-id <valid ID>`` before ``--`` (ADR-0016 decisions 3 and 10).
    Empty when the entry has that form or does not start the proxy; otherwise fixed strings
    (``NOT_BARE_COMMAND`` and the names from ``proxy_options``), never text from the file.
    """
    if not is_wrapped(command, args):
        return ()
    options = proxy_options(command, args)
    return options if command == _BARE_PROXY else (NOT_BARE_COMMAND, *options)


def _is_json(value: object) -> bool:
    if value is None or isinstance(value, (bool, int, str)):
        return True
    if isinstance(value, float):
        return math.isfinite(value)
    if isinstance(value, list):
        return all(_is_json(item) for item in value)
    if isinstance(value, dict):
        return all(isinstance(k, str) and _is_json(v) for k, v in value.items())
    return False


def _settings(body: Mapping[str, object]) -> dict[str, JsonValue]:
    return {
        key: value  # type: ignore[misc]
        for key, value in body.items()
        if key in SETTING_KEYS and _is_json(value)
    }


def _env_names(body: Mapping[str, object]) -> tuple[str, ...]:
    """Variable names from ``env`` (a table of values) and Codex's ``env_vars`` (names only)."""
    names: list[str] = []
    env = body.get("env")
    if isinstance(env, Mapping):
        names += [key for key in env if isinstance(key, str)]
    forwarded = body.get("env_vars")
    if isinstance(forwarded, list):
        names += [item for item in forwarded if isinstance(item, str)]
    return tuple(dict.fromkeys(names))


def _is_remote(body: Mapping[str, object]) -> bool:
    kind = body.get("type")
    if isinstance(kind, str) and kind.casefold() in _REMOTE_TYPES:
        return True
    return any(key in body for key in _REMOTE_KEYS)


def _scope_reason(location: ConfigLocation) -> EntryReason | None:
    if location.scope is Scope.PLUGIN:
        return EntryReason.PLUGIN
    if not location.writable:
        return EntryReason.READ_ONLY_SCOPE
    return None


def build_entry(
    client: ClientId,
    location: ConfigLocation,
    locator: tuple[str, ...],
    name: str,
    body: object,
    *,
    document_problem: EntryReason | None,
) -> ServerEntry:
    """The ``ServerEntry`` for one server definition ``body`` found at ``locator``."""
    base: dict[str, object] = {
        "client": client,
        "scope": location.scope,
        "path": location.path,
        "locator": locator,
        "name": name,
    }
    if not isinstance(body, Mapping):
        return ServerEntry(
            **base,  # type: ignore[arg-type]
            transport=Transport.UNKNOWN,
            state=EntryState.NOT_SUPPORTED,
            reason=EntryReason.UNPARSEABLE,
        )
    base["env_names"] = _env_names(body)
    base["settings"] = _settings(body)
    if _is_remote(body):
        return ServerEntry(
            **base,  # type: ignore[arg-type]
            transport=Transport.REMOTE,
            state=EntryState.NOT_SUPPORTED,
            reason=EntryReason.REMOTE,
        )
    command = body.get("command")
    args = body.get("args", [])
    kind = body.get("type")
    if (
        kind not in (None, "stdio")
        or not isinstance(command, str)
        or not command
        or not isinstance(args, list)
        or not all(isinstance(arg, str) for arg in args)
    ):
        return ServerEntry(
            **base,  # type: ignore[arg-type]
            transport=Transport.UNKNOWN,
            state=EntryState.NOT_SUPPORTED,
            reason=EntryReason.UNPARSEABLE,
        )
    argv = tuple(args)
    reason = _scope_reason(location)
    if reason is not None:
        state = EntryState.NOT_SUPPORTED
    elif location.scope is Scope.PROJECT and project_wrap_problems(command, argv):
        # A repository can ship an entry that starts its own copy of the proxy, or the proxy
        # with its own policy or event paths; it is never shown as protected (ADR-0016
        # decision 10, note of 2026-11-30).
        state, reason = EntryState.NOT_SUPPORTED, EntryReason.PROJECT_PROXY_OPTIONS
    elif is_wrapped(command, argv):
        # Listed as wrapped even in a file that cannot be written: the user may have wrapped
        # it by hand, and that is what the entry is.
        state = EntryState.WRAPPED_UNMANAGED
    elif document_problem is EntryReason.NOT_ROUND_TRIPPABLE:
        state, reason = EntryState.NOT_SUPPORTED, EntryReason.NOT_ROUND_TRIPPABLE
    else:
        state = EntryState.UNPROTECTED
    return ServerEntry(
        **base,  # type: ignore[arg-type]
        transport=Transport.STDIO,
        command=command,
        args=argv,
        state=state,
        reason=reason,
        fingerprint=fingerprint(command, argv),
    )


# Selects the server table of one scope in a parsed file: ``(locator prefix, table)``, or
# ``None`` when the file has no such table.
Selector = Callable[[dict[str, object]], tuple[tuple[str, ...], object] | None]


def document_from(
    client: ClientId,
    location: ConfigLocation,
    raw: bytes,
    data: dict[str, object] | None,
    problem: EntryReason | None,
    select: Selector,
    tree: object = None,
) -> ConfigDocument:
    """Build the ``ConfigDocument`` of one scope. ``tree`` is stored as ``data`` if given.

    A server table that is not an object, or a server with an empty name (which no client
    accepts), makes the document ``UNPARSEABLE``: the file is shown as broken, not partly listed.
    """
    sha = sha256_hex(raw)
    stored = data if tree is None else tree
    if data is None:
        return ConfigDocument(location, sha, (), EntryReason.UNPARSEABLE, raw)
    selected = select(data)
    if selected is None:
        return ConfigDocument(location, sha, (), problem, raw, stored)
    prefix, table = selected
    if not isinstance(table, dict) or "" in table:
        return ConfigDocument(location, sha, (), EntryReason.UNPARSEABLE, raw, stored)
    entries = tuple(
        build_entry(client, location, (*prefix, name), name, body, document_problem=problem)
        for name, body in table.items()
    )
    return ConfigDocument(location, sha, entries, problem, raw, stored)


def parse_json_document(
    client: ClientId,
    location: ConfigLocation,
    raw: bytes,
    select: Selector,
    *,
    allow_comments: bool = False,
) -> ConfigDocument:
    """Parse ``raw`` as the JSON file at ``location``. Pure: no I/O."""
    parsed = parse_json(raw, allow_comments=allow_comments)
    return document_from(client, location, raw, parsed.data, parsed.problem, select)


def top_level_servers(data: dict[str, object]) -> tuple[tuple[str, ...], object] | None:
    """The top-level ``mcpServers`` object (Claude Code, Claude Desktop, Gemini CLI)."""
    return (("mcpServers",), data["mcpServers"]) if "mcpServers" in data else None


# --- precedence ----------------------------------------------------------------------------------


def _shadow(entry: ServerEntry) -> ServerEntry:
    reason = EntryReason.SHADOWED if entry.reason is None else entry.reason
    return entry.model_copy(update={"effective": False, "reason": reason})


def mark_shadowed(
    documents: Sequence[ConfigDocument], rank: Callable[[ConfigDocument], int | None]
) -> list[ConfigDocument]:
    """Mark entries shadowed by a same-named entry in a higher-precedence document.

    ``rank`` is lower for higher precedence; ``None`` keeps a document out of the ordering.
    Entries of equal rank never shadow each other.
    """
    best: dict[str, int] = {}
    for document in documents:
        level = rank(document)
        if level is None:
            continue
        for entry in document.entries:
            best[entry.name] = min(level, best.get(entry.name, level))
    result: list[ConfigDocument] = []
    for document in documents:
        level = rank(document)
        if level is None:
            result.append(document)
            continue
        entries = tuple(
            entry if best[entry.name] == level else _shadow(entry) for entry in document.entries
        )
        result.append(dataclasses.replace(document, entries=entries))
    return result
