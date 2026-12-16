"""Request-derived scope: the sensitive values a prompt names, as digests (ADR-0023 section 2).

Extraction is deterministic and local; no model reads the prompt. A candidate value is found
per ``core.scope.SensitiveKind`` and only its canonical form (``core.scope.canonical``) is
stored, as one kind-tagged digest in the scheme of ``destinations.py``. Coverage is one-way: a
call value is named when that digest is among the digests of the call value's ``forms``, so a
request naming ``/work/notes/todo.md`` does not cover ``/etc/todo.md``:

* ``recipient``: email addresses and ``mailto:`` addresses.
* ``url``: ``http``/``https`` URLs, whole (path and query count: ``forms`` keeps them).
* ``path``: path-like tokens (anything with a ``/`` or ``\\``, a ``~`` or drive prefix, or a bare
  file name with an extension) and path-like quoted literals.
* ``identifier``: tokens with a digit or one of ``- _ . : / #`` (``#123`` also gives ``123``),
  and quoted literals.

Plain dictionary words are not recorded, with one exception (ADR-0023 amendment 2026-12-16):
a plain word directly before or after a fixed resource noun (``repository``, ``document``,
``channel``, ...) is an ``identifier``, unless it is one of a fixed set of determiners and
connectives, so "the app repository" and "repository app" name ``app`` while "the new
document" names nothing.
A stored record is therefore no copy of the prose (ADR-0013). Only digests leave this module;
they are guessable pseudonyms, not encryption.
A value in text the user did not type counts as named (ADR-0023 section 2, residual).
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator

from mcp_security_proxy.core.scope import SensitiveKind, canonical
from mcp_security_proxy.intent.destinations import (
    _EMAIL,
    _MAILTO,
    MAX_TEXT_CHARS,
    destination_digest,
)
from mcp_security_proxy.intent.store import MAX_DIGESTS

__all__ = ["MAX_QUOTED_CHARS", "scope_digest", "scope_digests"]

MAX_QUOTED_CHARS = 256  # a longer quoted span is prose, not a literal

_URL = re.compile(r"https?://[^\s<>\"'`\\^|{}]+", re.IGNORECASE)
_ADDRESS_SPLIT = re.compile(r"[\s,;]+")
# A quote opens after a non-word character and closes before one: apostrophes stay prose.
_QUOTED = re.compile(
    r"(?<!\w)(?:\"([^\"\n]+)\"|'([^'\n]+)'|`([^`\n]+)`|\u201c([^\u201d\n]+)\u201d|\u2018([^\u2019\n]+)\u2019)(?!\w)"
)
_TOKEN = re.compile(r"[^\s,;]+")
_LEADING = "\"'`\u201c\u201d\u2018\u2019([{<"
_TRAILING = "\"'`\u201c\u201d\u2018\u2019)]}>,;:!?.*"
_IDENTIFIER_CHARS = frozenset("-_.:/#")
_PATH_PREFIX = re.compile(r"(?:[A-Za-z]:[\\/]|\.{1,2}[\\/]|~[\\/]|[\\/])")
_QUOTED_FILE = re.compile(r"\w\.[A-Za-z][A-Za-z0-9]{0,7}$")
_FILE_NAME = re.compile(r"\w[\w.-]*\.[A-Za-z][A-Za-z0-9]{0,7}")

_RESOURCE_NOUNS = (
    "repository|repo|document|doc|file|folder|directory|channel|project|branch|ticket|page"
    "|table|database|bucket|workspace|team|board|list|issue"
)
_DETERMINERS = frozenset(
    {"the", "a", "an", "this", "that", "my", "our", "your", "their", "its"}
    | {"new", "same", "each", "every", "any", "some", "other", "all"}
    # Connectives and prepositions, so "the repository and" or "file to" names nothing.
    | {"and", "or", "but", "then", "to", "for", "in", "on", "of", "with", "from", "at", "by"}
    | {"into", "about", "as", "is", "are", "was", "called", "named"}
)
# A plain word is letters only, whole (not part of a name such as ``my-app`` or ``app.py``).
# Zero-width lookaheads, so one noun can serve the word before it and the word after it.
_WORD = r"[^\W\d_]+"
_BEFORE = re.compile(
    rf"(?=(?<![\w./\\:#@-])({_WORD})\s+(?:{_RESOURCE_NOUNS})(?![\w-]))", re.IGNORECASE
)
_AFTER = re.compile(
    rf"(?=(?<![\w./\\:#@-])(?:{_RESOURCE_NOUNS})\s+({_WORD})(?!\w|[-./\\:#@]\w))",
    re.IGNORECASE,
)


def scope_digest(kind: SensitiveKind, form: str) -> str:
    """The digest of one normalised form of a value of ``kind``."""
    return destination_digest(kind.value, form)


def _has_content(text: str) -> bool:
    return any(c.isalnum() for c in text)


def _identifier_like(token: str) -> bool:
    return _has_content(token) and any(c.isdigit() or c in _IDENTIFIER_CHARS for c in token)


def _path_like(token: str, *, quoted: bool = False) -> bool:
    if not _has_content(token):
        return False
    if _PATH_PREFIX.match(token) or "/" in token or "\\" in token:
        return True
    if quoted:  # a quoted file name may hold spaces
        return _QUOTED_FILE.search(token) is not None
    return _FILE_NAME.fullmatch(token) is not None


def _identifiers(token: str) -> Iterator[str]:
    if _identifier_like(token):
        yield token
    if "#" in token:  # "#123", "owner/repo#12": the parts count as well
        for part in token.split("#"):
            if part and part != token and _identifier_like(part):
                yield part


def _resource_names(text: str) -> Iterator[str]:
    """Plain words directly before or after a resource noun, except determiners."""
    for pattern in (_BEFORE, _AFTER):
        for match in pattern.finditer(text):
            word = match.group(1)
            if word.lower() not in _DETERMINERS:
                yield word


def _scrub(pattern: re.Pattern[str], text: str, take: Callable[[re.Match[str]], None]) -> str:
    """``text`` with every match handed to ``take`` and replaced by a space."""

    def blank(match: re.Match[str]) -> str:
        take(match)
        return " "

    return pattern.sub(blank, text)


def _url(url: str) -> str:
    url = url.rstrip(".,;:!?")
    for close, opening in ((")", "("), ("]", "[")):
        while url.endswith(close) and url.count(close) > url.count(opening):
            url = url[:-1]
    return url


def _candidates(text: str) -> Iterator[tuple[SensitiveKind, str]]:
    """Every candidate value in ``text`` with its kind; lazily, so a caller can stop early."""
    urls: list[str] = []
    recipients: list[str] = []

    def take_url(match: re.Match[str]) -> None:
        urls.append(_url(match.group(0)))

    def take_mailto(match: re.Match[str]) -> None:
        address, _, _ = match.group(1).partition("?")
        recipients.extend(part.rstrip(".:!,") for part in _ADDRESS_SPLIT.split(address) if part)

    def take_email(match: re.Match[str]) -> None:
        local, host = match.groups()
        recipients.append(f"{local.strip('.')}@{host.rstrip('.')}")

    # URLs first, blanked out afterwards, so their paths are not read as addresses or paths.
    rest = _scrub(_URL, text, take_url)
    rest = _scrub(_MAILTO, rest, take_mailto)
    rest = _scrub(_EMAIL, rest, take_email)
    yield from ((SensitiveKind.URL, url) for url in urls)
    yield from ((SensitiveKind.RECIPIENT, address) for address in recipients)
    literals: list[str] = []

    def take_quoted(match: re.Match[str]) -> None:
        literal = next(group for group in match.groups() if group is not None).strip()
        if literal and len(literal) <= MAX_QUOTED_CHARS and _has_content(literal):
            literals.append(literal)

    rest = _scrub(_QUOTED, rest, take_quoted)
    for literal in literals:
        yield SensitiveKind.IDENTIFIER, literal
        if _path_like(literal, quoted=True):
            yield SensitiveKind.PATH, literal
    for name in _resource_names(rest):
        yield SensitiveKind.IDENTIFIER, name
    for match in _TOKEN.finditer(rest):
        token = match.group(0).lstrip(_LEADING).rstrip(_TRAILING)
        if not token:
            continue
        for identifier in _identifiers(token):
            yield SensitiveKind.IDENTIFIER, identifier
        if _path_like(token):
            yield SensitiveKind.PATH, token


def scope_digests(text: str) -> frozenset[str]:
    """The digests of the canonical form of every sensitive value ``text`` names.

    Bounded: it stops once the set exceeds ``MAX_DIGESTS``, which the store then refuses to
    keep whole. ``text`` longer than ``MAX_TEXT_CHARS`` names nothing (the hook checks first).
    """
    digests: set[str] = set()
    if len(text) > MAX_TEXT_CHARS:
        return frozenset()
    for kind, value in _candidates(text):
        form = canonical(kind, value)
        if form is not None:
            digests.add(scope_digest(kind, form))
        if len(digests) > MAX_DIGESTS:
            break
    return frozenset(digests)
