"""Terminal text for ``discover``: escaped, with credentials masked (ADR-0016, decision 6).

A hostile repository's ``.mcp.json`` can carry terminal escape sequences, so every value taken
from a file is escaped before it is shown. Environment values never reach this module (entries
hold names only) and are shown as a fixed mask; inside arguments, URL user information, query
values and fragments, and the values of credential-looking options are masked as well.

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

__all__ = [
    "MASK",
    "client_notice",
    "escape",
    "escape_line",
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
# Option names that usually carry a credential: ``--token=...``, ``--api-key ...``.
_SECRET_NAME = re.compile(
    r"(?i)(token|secret|passw(or)?d|pwd|api[-_]?key|access[-_]?key|auth|credential|bearer|cookie)"
)
_OPTION = re.compile(r"^(-{1,2}[A-Za-z0-9][A-Za-z0-9_.-]*)(=)(.*)$", re.DOTALL)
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


def mask_arg(arg: str) -> str:
    """``arg`` with URL credentials, query values and ``--secret=value`` values masked."""
    masked = _URL.sub(lambda m: _mask_url(m.group(0)), arg)
    option = _OPTION.match(masked)
    if option and _SECRET_NAME.search(option.group(1)):
        masked = option.group(1) + "=" + MASK
    return _BEARER.sub(lambda m: m.group(1) + m.group(2) + MASK, masked)


def mask_args(args: Sequence[str]) -> list[str]:
    """Mask every argument, and the argument after an option that names a credential."""
    result: list[str] = []
    hide_next = False
    for arg in args:
        if hide_next:
            result.append(MASK)
            hide_next = False
            continue
        result.append(mask_arg(arg))
        hide_next = arg.startswith("-") and "=" not in arg and bool(_SECRET_NAME.search(arg))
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
        lines.append(f"{inner}settings: {escape(entry.settings)}")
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


def _mask_tree(value: object, key: str | None = None) -> object:
    """A plain JSON tree with every value that could hold a secret masked.

    ``env`` values become ``MASK``; ``args`` go through ``mask_args`` and ``command`` through
    ``mask_arg``; ``SETTING_KEYS`` values are shown as ``discover`` shows them. Every other
    string (URLs, headers, anything outside a server entry) becomes ``MASK``: a diff's context
    lines can reach well beyond the entry that changed.
    """
    if key == "env" and isinstance(value, dict):
        return {name: MASK for name in value}
    if key == "args" and isinstance(value, list) and all(isinstance(a, str) for a in value):
        return mask_args(value)
    if key == "command" and isinstance(value, str):
        return mask_arg(value)
    if key in SETTING_KEYS:
        return value
    if isinstance(value, dict):
        return {name: _mask_tree(item, name) for name, item in value.items()}
    if isinstance(value, list):
        return [_mask_tree(item) for item in value]
    if isinstance(value, str):
        return MASK
    return value


def _mask_toml_values(node: object) -> None:
    """``_mask_tree``'s rules applied in place to a ``tomlkit`` tree (layout is kept)."""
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
        if name == "env" and isinstance(value, MutableMapping):
            for variable in list(value):
                value[variable] = MASK
        elif name == "args" and isinstance(value, list) and all(isinstance(a, str) for a in value):
            for index, masked in enumerate(mask_args([str(a) for a in value])):
                value[index] = masked
        elif name == "command" and isinstance(value, str):
            node[name] = mask_arg(str(value))
        elif name in SETTING_KEYS:
            continue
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
