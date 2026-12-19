"""Normalised forms of sensitive argument values (ADR-0023 section 3).

The policy engine, the intent hook and the pipeline must agree on when a value in a tool call
"is" a value the user named. This module is that single definition. It is pure, local and
bounded, and it never logs. Every function returns ``None`` (or nothing) for a value it cannot
judge; a caller treats that as out of scope, never as a match.

The relation is one-directional. ``canonical(kind, value)`` is the single full form of a value
the user named or the policy pins. ``forms(kind, value)`` gives every form under which a *call*
value is covered. A call value is covered when ``canonical(named)`` is one of ``forms(call)``.
Never compare the forms of two values with each other: for paths, ``/work/a.md`` and
``/etc/a.md`` share the suffix ``a.md`` but neither covers the other. Forms:

* ``recipient``: the address, trimmed and lowercased. A ``mailto:`` prefix is dropped.
* ``url``: lowercased scheme and host, the path with dot segments removed and no trailing
  slash, and the query kept as written. A changed path or query is a different value, so an
  attacker cannot carry data in a path or query the user did not name. Fragments are dropped.
* ``path``: separators unified to ``/``, ``.`` segments removed, ``..`` refused, case folded,
  and every component suffix of at least one component (``a/b/c.md``, ``b/c.md``, ``c.md``).
  A request that names ``c.md`` therefore covers ``/work/a/b/c.md``.
* ``identifier``: trimmed and case folded, exact.
"""

from __future__ import annotations

from collections.abc import Iterator
from enum import StrEnum
from urllib.parse import urlsplit

__all__ = ["MAX_VALUE_CHARS", "SensitiveKind", "canonical", "covered", "forms"]

MAX_VALUE_CHARS = 2048  # longer values are not judged: out of scope, so the call asks
_MAX_PATH_PARTS = 64


class SensitiveKind(StrEnum):
    """The kind of a sensitive argument (ADR-0023 section 3)."""

    RECIPIENT = "recipient"
    URL = "url"
    PATH = "path"
    IDENTIFIER = "identifier"


def _printable(value: str) -> bool:
    return value.isprintable() and not any(c.isspace() for c in value)


def _recipient(value: str) -> Iterator[str]:
    text = value.strip()
    if text[:7].lower() == "mailto:":
        text = text[7:]
    local, at, domain = text.partition("@")
    if at and local and domain and "@" not in domain and _printable(text):
        yield text.lower()


def _url(value: str) -> Iterator[str]:
    text = value.strip()
    if not _printable(text):
        return
    try:
        parts = urlsplit(text)
        host = parts.hostname
        port = parts.port
    except ValueError:
        return
    if parts.scheme.lower() not in ("http", "https") or not host:
        return
    segments: list[str] = []
    for segment in parts.path.split("/"):
        if segment in ("", "."):
            continue
        if segment == "..":
            if not segments:
                return
            segments.pop()
            continue
        segments.append(segment)
    authority = host.lower() if port is None else f"{host.lower()}:{port}"
    path = "/".join(segments)
    form = f"{parts.scheme.lower()}://{authority}" + (f"/{path}" if path else "")
    yield form + (f"?{parts.query}" if parts.query else "")


def _path(value: str) -> Iterator[str]:
    text = value.strip().replace("\\", "/")
    if not text or not text.isprintable():
        return
    parts = [part for part in text.split("/") if part not in ("", ".")]
    if not parts or ".." in parts or len(parts) > _MAX_PATH_PARTS:
        return
    folded = [part.casefold() for part in parts]
    for start in range(len(folded)):
        yield "/".join(folded[start:])


def _identifier(value: str) -> Iterator[str]:
    text = value.strip()
    if text and text.isprintable():
        yield text.casefold()


_FORMS = {
    SensitiveKind.RECIPIENT: _recipient,
    SensitiveKind.URL: _url,
    SensitiveKind.PATH: _path,
    SensitiveKind.IDENTIFIER: _identifier,
}


def forms(kind: SensitiveKind, value: str) -> tuple[str, ...]:
    """Every normalised form of ``value``; empty when the value cannot be judged."""
    if len(value) > MAX_VALUE_CHARS:
        return ()
    return tuple(dict.fromkeys(_FORMS[kind](value)))


def canonical(kind: SensitiveKind, value: str) -> str | None:
    """The full normalised form of a named or pinned value; ``None`` if it cannot be judged."""
    found = forms(kind, value)
    return found[0] if found else None


def covered(kind: SensitiveKind, call_value: str, named: str) -> bool:
    """Whether ``named`` (a :func:`canonical` form) covers ``call_value``."""
    return named in forms(kind, call_value)
