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
from collections.abc import Iterable, Sequence

from mcp_security_proxy.clients.model import (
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
    "mask_arg",
    "mask_args",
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
