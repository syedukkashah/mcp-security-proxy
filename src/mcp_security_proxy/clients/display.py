"""Terminal text for ``discover``: escaped, with credentials masked (ADR-0016, decision 6).

A hostile repository's ``.mcp.json`` can carry terminal escape sequences, so every value taken
from a file is escaped before it is shown. Environment values never reach this module (entries
hold names only) and are shown as a fixed mask. Inside arguments, masking is pattern-based (see
``mask_arg`` and ``mask_args``): URL user information, query values and fragments, the values of
credential-looking names in every ``NAME=value``, ``--name value`` and ``Header: value`` form,
``-e``/``--env`` assignments and ``Bearer`` tokens. Patterns can miss an unusual form, so they
lean towards masking a harmless value rather than showing a secret (docs/onboarding.md).

Pure functions returning strings; nothing here prints.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, MutableMapping, Sequence

import tomlkit
from tomlkit.container import Container
from tomlkit.exceptions import TOMLKitError
from tomlkit.items import AoT, Array, InlineTable, Item, Table, Whitespace

from mcp_security_proxy.clients._jsonconfig import BOM, json_style, parse_json, serialise_json
from mcp_security_proxy.clients.model import (
    SETTING_KEYS,
    ClientId,
    ConfigDocument,
    EntryState,
    Scope,
    ServerEntry,
    Transport,
)
from mcp_security_proxy.core.namespace import lookalikes_of

__all__ = [
    "MASK",
    "client_notice",
    "escape",
    "escape_line",
    "lookalike_lines",
    "mask_arg",
    "mask_args",
    "masked_view",
    "render_discover",
    "render_document",
    "render_entry",
]

MASK = "***"

# Fixed notices for servers defined outside the files listed (Phase 5 plan, fact 16).
_NOTICES: dict[ClientId, str] = {
    ClientId.CLAUDE_CODE: (
        "Servers bundled by Claude Code plugins are defined elsewhere and not listed."
    ),
    ClientId.CLAUDE_DESKTOP: (
        "Claude Desktop extensions and remote connectors are configured elsewhere and not listed."
    ),
    ClientId.CODEX: "Codex plugin servers and profiles are not listed.",
    ClientId.GEMINI: (
        "Servers bundled by Gemini CLI extensions are defined elsewhere and not listed."
    ),
}

# Files are listed project first, as the user is most likely not to have written those.
_SCOPE_ORDER = {
    Scope.PROJECT: 0,
    Scope.LOCAL: 1,
    Scope.USER: 2,
    Scope.SYSTEM: 3,
    Scope.MANAGED: 4,
    Scope.PLUGIN: 5,
}

_URL = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://[^\s\"'<>]*")
_USERINFO = re.compile(r"^([A-Za-z][A-Za-z0-9+.-]*://)([^/?#]*@)")
# Names that usually carry a credential: ``--token=...``, ``API_KEY=...``, ``X-Api-Key: ...``.
# ``key`` and ``pat`` count only as a word part (``--key``, ``private_key``, ``apiKey``,
# ``GITHUB_PAT``), so ``monkey``, ``path`` and ``PATH`` stay readable.
_SECRET_NAME = re.compile(
    r"(?i:token|secret|passw(?:or)?d|passphrase|pwd|api[-_]?key|access[-_]?key|auth|credential"
    r"|bearer|cookie|private|session)"
    r"|(?<![A-Za-z])(?i:key|pat)(?i:s)?(?![A-Za-z])"
    r"|(?:Key|Pat)s?(?![a-z])"
)
# One ``NAME=value`` or ``NAME: value`` inside an argument; ``-`` and ``--`` belong to the name.
_ASSIGN = re.compile(
    r"(?<![A-Za-z0-9_.\-/@])(?P<name>-{0,2}[A-Za-z0-9_][A-Za-z0-9_.-]*)(?P<sep>[ \t]*[=:][ \t]*)"
)
# The same, spanning the whole argument: everything after the separator is the value.
_WHOLE = re.compile(r"(?P<name>-{0,2}[A-Za-z0-9_][A-Za-z0-9_.-]*)(?P<sep>[ \t]*[=:][ \t]*)")
# Docker's ``-e NAME=value`` and ``--env=NAME=value``: the value is masked whatever the name.
_ENV_FLAG = re.compile(r"(?:^|\s)(?:-e|--env)(?:[ \t]+|=)$")
_ENV_ATTACHED = re.compile(r"-e[A-Za-z_]")
_ENV_OPTIONS = frozenset({"-e", "--env"})
# Where an unquoted ``NAME=value`` value ends inside a shell string.
_SHELL_END = frozenset(" \t\r\n&|;<>()`")
_BEARER = re.compile(r"(?i)\b(bearer|basic|token)(\s+)\S+")


def escape(value: object) -> str:
    """Compact JSON for ``value`` with every non-ASCII and control character escaped.

    ``ensure_ascii`` escapes everything outside ASCII and every C0 control; DEL, the one ASCII
    control it leaves, can occur only inside a string and is escaped here. The same standard as
    the approval prompt's escape, copied so this package imports nothing outside ``core``.
    """
    text = json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    )
    return text.replace("\x7f", "\\u007f")


def _mask_url(url: str) -> str:
    url = _USERINFO.sub(lambda m: m.group(1) + MASK + "@", url, count=1)
    head, sep, fragment = url.partition("#")
    base, qsep, query = head.partition("?")
    if qsep:
        parts = []
        for part in query.split("&"):
            key, eq, _value = part.partition("=")
            parts.append(f"{key}={MASK}" if eq else MASK if part else part)
        base = base + "?" + "&".join(parts)
    return base + ("#" + MASK if sep and fragment else sep)


def _secret(name: str, before: str = "") -> bool:
    """Whether the value after ``name`` (preceded by ``before``) is to be masked."""
    return bool(_SECRET_NAME.search(name) or _ENV_FLAG.search(before) or _ENV_ATTACHED.match(name))


def _value_end(text: str, start: int, sep: str, quote: str | None) -> int:
    """Where the value starting at ``start`` ends, erring towards the end of ``text``.

    Inside a quoted string (``quote``), the value runs to its closing quote. A value that opens
    a quote runs to that quote's end. After ``:`` (a header) the value runs to the end of the
    line or the next quote. After ``=`` it runs to the first unquoted shell separator, so
    ``set TOKEN=x&& npx srv`` keeps ``&& npx srv``; quoted and escaped parts are skipped whole.
    """
    if quote is not None:
        close = text.find(quote, start)
        return len(text) if close < 0 else close
    if start < len(text) and text[start] in "\"'":
        close = text.find(text[start], start + 1)
        return len(text) if close < 0 else close + 1
    if ":" in sep:
        ends = [i for i in (text.find(c, start) for c in "\"'\r\n") if i >= 0]
        return min(ends, default=len(text))
    index = start
    while index < len(text) and text[index] not in _SHELL_END:
        char = text[index]
        if char in "\"'":
            close = text.find(char, index + 1)
            index = len(text) if close < 0 else close + 1
        else:
            index += 2 if char == "\\" else 1
    return min(index, len(text))


def _mask_assignments(text: str) -> str:
    """Every credential-looking ``NAME=value`` or ``NAME: value`` in ``text`` masked."""
    out: list[str] = []
    pos = scanned = 0
    quote: str | None = None  # the quote open at ``scanned``, tracked in one pass
    while (match := _ASSIGN.search(text, pos)) is not None:
        for char in text[scanned : match.start()]:
            if quote is None and char in "\"'":
                quote = char
            elif char == quote:
                quote = None
        scanned = match.start()
        out.append(text[pos : match.end()])
        pos = match.end()
        if _secret(match.group("name"), text[: match.start()]):
            out.append(MASK)
            pos = _value_end(text, pos, match.group("sep"), quote)
    out.append(text[pos:])
    return "".join(out)


def mask_arg(arg: str) -> str:
    """``arg`` with credentials masked; pattern-based, so it leans towards over-masking.

    Masked: URL user information, query values and fragments; the value after any
    credential-looking name, with or without dashes, after ``=`` or ``:`` (``--token=x``,
    ``--password:x``, ``API_KEY=x``, ``X-Api-Key: x``), also inside a longer shell string;
    ``--env=NAME=value`` and ``-eNAME=value`` whatever the name; and ``Bearer``/``Basic`` tokens.
    """
    masked = _URL.sub(lambda m: _mask_url(m.group(0)), arg)
    whole = _WHOLE.match(masked)
    if whole and _secret(whole.group("name")):
        masked = masked[: whole.end()] + MASK
    else:
        masked = _mask_assignments(masked)
    return _BEARER.sub(lambda m: m.group(1) + m.group(2) + MASK, masked)


def _hides_next(arg: str) -> bool:
    """Whether ``arg`` is an option or header name whose value is the next argument."""
    if arg.startswith("-") and "=" not in arg and ":" not in arg:
        return bool(_SECRET_NAME.search(arg))
    whole = _WHOLE.fullmatch(arg)
    return bool(whole and _secret(whole.group("name")))


def mask_args(args: Sequence[str]) -> list[str]:
    """Mask every argument, plus the argument after a credential option or ``-e``/``--env``.

    ``--token x`` and ``X-Api-Key: x`` (split in two) hide ``x`` whole; after ``-e`` or
    ``--env``, an argument holding ``=`` (Docker's ``-e NAME=value``) keeps only its name.
    """
    result: list[str] = []
    hide_next = env_next = False
    for arg in args:
        if hide_next:
            result.append(MASK)
        elif env_next and "=" in arg:
            result.append(arg.partition("=")[0] + "=" + MASK)
        else:
            result.append(mask_arg(arg))
        hide_next = not hide_next and _hides_next(arg)
        env_next = arg in _ENV_OPTIONS
    return result


def client_notice(client: ClientId) -> str:
    return _NOTICES[client]


def _state_text(entry: ServerEntry) -> str:
    text = entry.state.value
    if entry.state is EntryState.NOT_SUPPORTED and entry.reason is not None:
        text += f" ({entry.reason.value})"
    if not entry.effective:
        text += ", shadowed: the client does not use this entry"
    return text


def render_entry(entry: ServerEntry, indent: str = "  ") -> str:
    """One entry: name, transport and state, then command, masked arguments, env names."""
    lines = [f"{indent}{escape(entry.name)}  {entry.transport.value}  {_state_text(entry)}"]
    inner = indent + "  "
    if entry.transport is Transport.STDIO and entry.command is not None:
        lines.append(f"{inner}command: {escape(mask_arg(entry.command))}")
        lines.append(f"{inner}args: {escape(mask_args(entry.args))}")
    if entry.env_names:
        lines.append(f"{inner}env: " + ", ".join(f"{escape(n)}={MASK}" for n in entry.env_names))
    if entry.settings:
        settings = {
            name: value if _plain_setting(value) else _mask_tree(value)
            for name, value in entry.settings.items()
        }
        lines.append(f"{inner}settings: {escape(settings)}")
    return "\n".join(lines)


def render_document(document: ConfigDocument) -> str:
    """A file header (client, scope, path, problem) followed by its entries."""
    location = document.location
    header = f"{location.client.value}  {location.scope.value}  {escape(str(location.path))}"
    if not location.writable:
        header += "  (read-only)"
    if document.problem is not None:
        header += f"  [{document.problem.value}: never written]"
    lines = [header]
    if document.entries:
        lines += [render_entry(entry) for entry in document.entries]
    else:
        lines.append("  (no servers)")
    return "\n".join(lines)


def render_discover(documents: Iterable[ConfigDocument]) -> str:
    """The ``discover`` listing: per client, files project-first, then the client's notice."""
    ordered = sorted(
        documents,
        key=lambda d: (list(ClientId).index(d.location.client), _SCOPE_ORDER[d.location.scope]),
    )
    if not ordered:
        return "No MCP client configuration files found."
    blocks: list[str] = []
    for index, document in enumerate(ordered):
        client = document.location.client
        blocks.append(render_document(document))
        if index + 1 == len(ordered) or ordered[index + 1].location.client is not client:
            blocks.append(client_notice(client))
    return "\n".join(blocks) + "\n"


def lookalike_lines(names: Iterable[str]) -> list[str]:
    """Report-only ``lookalike_of`` lines for configured server names (ADR-0021 section 4).

    Empty when no name resembles another. It never changes what ``protect`` does: wrapping a
    server is what brings it under the listing-time namespace checks.
    """
    found = lookalikes_of(names)
    if not found:
        return []
    lines = ["Server names that look like another configured name (report only):"]
    for name, others in found.items():
        lines.append(f"  {escape(name)}  lookalike_of: {', '.join(escape(o) for o in others)}")
    return lines


# --- masked views for diffs (ADR-0016 decision 6) ------------------------------------------------


def escape_line(line: str) -> str:
    """``line`` with every control and non-ASCII character as ``\\uXXXX``; no quotes added.

    The standard of ``escape`` for one diff line: printable ASCII passes, nothing else does.
    """
    out: list[str] = []
    for char in line:
        code = ord(char)
        if 0x20 <= code < 0x7F:
            out.append(char)
        elif code > 0xFFFF:
            code -= 0x10000
            out.append(f"\\u{0xD800 + (code >> 10):04x}\\u{0xDC00 + (code & 0x3FF):04x}")
        else:
            out.append(f"\\u{code:04x}")
    return "".join(out)


# Tables whose values are server entries: ``mcpServers`` (JSON clients, also under a Claude
# Code project) and Codex's ``mcp_servers``.
_SERVER_TABLES = frozenset({"mcpServers", "mcp_servers"})


def _is_scalar(value: object) -> bool:
    return value is None or isinstance(value, (str, int, float, bool))


def _plain_setting(value: object) -> bool:
    """A setting value shown as is: a scalar or a list of scalars, nothing nested."""
    return _is_scalar(value) or (isinstance(value, list) and all(map(_is_scalar, value)))


def _mask_entry(entry: dict[str, object]) -> dict[str, object]:
    """One server entry: ``env`` names only, ``args`` and ``command`` masked, plain settings."""
    masked: dict[str, object] = {}
    for name, value in entry.items():
        if name == "env" and isinstance(value, dict):
            masked[name] = {variable: MASK for variable in value}
        elif name == "args" and isinstance(value, list) and all(isinstance(a, str) for a in value):
            masked[name] = mask_args(value)
        elif name == "command" and isinstance(value, str):
            masked[name] = mask_arg(value)
        elif name in SETTING_KEYS and _plain_setting(value):
            masked[name] = value
        else:
            masked[name] = _mask_tree(value)
    return masked


def _mask_tree(value: object, key: str | None = None) -> object:
    """A plain JSON tree with every value that could hold a secret masked.

    Inside a server entry (a value of an ``mcpServers`` or ``mcp_servers`` table), ``env``
    values become ``MASK``, ``args`` go through ``mask_args``, ``command`` through ``mask_arg``,
    and ``SETTING_KEYS`` values are shown when they are scalars or lists of scalars. Every other
    string (URLs, headers, nested settings, anything outside a server entry) becomes ``MASK``:
    a diff's context lines can reach well beyond the entry that changed.
    """
    if isinstance(value, dict):
        if key in _SERVER_TABLES:
            return {
                name: _mask_entry(item) if isinstance(item, dict) else _mask_tree(item)
                for name, item in value.items()
            }
        return {name: _mask_tree(item, name) for name, item in value.items()}
    if isinstance(value, list):
        return [_mask_tree(item) for item in value]
    if isinstance(value, str):
        return MASK
    return value


def _mask_toml_values(node: object, *, entry: bool = False) -> None:
    """``_mask_tree``'s rules applied in place to a ``tomlkit`` tree (layout is kept).

    ``entry`` is true when ``node`` is a server entry, a value of an ``mcp_servers`` table.
    """
    if isinstance(node, list):  # Array and AoT
        for index, value in enumerate(list(node)):
            if isinstance(value, str):
                node[index] = MASK
            else:
                _mask_toml_values(value)
        return
    if not isinstance(node, MutableMapping):
        return
    for name in list(node):
        value = node[name]
        if entry and name == "env" and isinstance(value, MutableMapping):
            for variable in list(value):
                value[variable] = MASK
        elif (
            entry
            and name == "args"
            and isinstance(value, list)
            and all(isinstance(a, str) for a in value)
        ):
            for index, masked in enumerate(mask_args([str(a) for a in value])):
                value[index] = masked
        elif entry and name == "command" and isinstance(value, str):
            node[name] = mask_arg(str(value))
        elif entry and name in SETTING_KEYS and _plain_setting(value):
            continue
        elif name in _SERVER_TABLES and isinstance(value, MutableMapping):
            for server in list(value):
                item = value[server]
                if isinstance(item, str):
                    value[server] = MASK
                else:
                    _mask_toml_values(item, entry=isinstance(item, MutableMapping))
        elif isinstance(value, str):
            node[name] = MASK
        else:
            _mask_toml_values(value)


def _toml_children(node: object) -> list[object]:
    if isinstance(node, (Table, InlineTable)):
        return [item for _key, item in node.value.body]
    if isinstance(node, Container):
        return [item for _key, item in node.body]
    if isinstance(node, AoT):
        return list(node.body)
    if isinstance(node, Array):
        # Comments inside a multi-line array sit in its item groups (tomlkit 0.13+).
        children: list[object] = []
        for group in getattr(node, "_value", ()):
            children += [getattr(group, "comment", None), getattr(group, "value", None)]
        return [child for child in children if child is not None]
    return []


def _mask_toml_comments(node: object) -> None:
    """Every comment in a ``tomlkit`` tree replaced by ``# ***``: a comment can hold anything."""
    for child in _toml_children(node):
        if isinstance(child, Item) and not isinstance(child, Whitespace):
            trivia = child.trivia
            if trivia.comment:
                trivia.comment = f"# {MASK}"
        _mask_toml_comments(child)


def masked_view(raw: bytes, *, toml: bool) -> bytes | None:
    """``raw`` re-serialised with every secret-bearing value masked, for ``diff.masked_diff``.

    JSON keeps the file's style (BOM, newlines, trailing newline); TOML keeps its layout through
    ``tomlkit``, with comments masked too. ``None`` when ``raw`` does not parse: such a file is
    never written, so it is never diffed.
    """
    if toml:
        body = raw[len(BOM) :] if raw.startswith(BOM) else raw
        try:
            tree = tomlkit.parse(body.decode("utf-8"))
        except (UnicodeDecodeError, ValueError, TOMLKitError, RecursionError):
            return None
        _mask_toml_values(tree)
        _mask_toml_comments(tree)
        return tomlkit.dumps(tree).encode("utf-8")
    parsed = parse_json(raw)
    if parsed.data is None:
        return None
    return serialise_json(_mask_tree(parsed.data), json_style(raw))
