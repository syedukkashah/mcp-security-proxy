"""Destinations named in text or in tool-call arguments, as digests (ADR-0013 §3).

A destination is an email address, or the authority host of an ``http``/``https`` URL, found
anywhere in a string. A ``mailto`` URL names email recipients, never a host: in a prompt only its
address component counts (query text is not proof of another recipient); in a call its
``to``/``cc``/``bcc`` headers count too, which can only add destinations to check. Bare host
names in prose are not destinations, because file names look like hosts.

Hosts are canonicalized with the policy's destination rules (``policy/constraints.py``):
lowercase, one trailing dot removed, IDNA-encoded, valid DNS labels, and IP literals and
all-numeric hosts rejected. ``intent/`` may not import ``policy/``, so the rules are repeated
here and a parity test checks both against one table. Intent additionally rejects single-label
(intranet) hosts. Email addresses compare whole: the local part lowercased, the host
canonicalized.

A token that looks like a destination but fails those rules is *rejected*. The hook ignores a
rejected token; for a call it counts as a destination the user cannot have named, which can only
raise a verdict. Scanning prose is deliberately lenient about trailing sentence punctuation.

Only digests leave this module: unsalted SHA-256 of the UTF-8 bytes
``intent-destination/1 NUL <kind> NUL <canonical value>``, kind ``email`` or ``host`` (and, in
``scope.py``, a sensitive kind). They are guessable pseudonyms, not encryption. For
``host_match = "subdomains"`` each call host also carries the digests of its ancestors with at
least two labels, nearest first.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Literal
from urllib.parse import unquote, urlsplit

__all__ = [
    "DIGEST_VERSION",
    "MAX_DEPTH",
    "MAX_NODES",
    "MAX_TEXT_CHARS",
    "Found",
    "canonical_email",
    "canonical_host",
    "destination_digest",
    "from_arguments",
    "from_prompt",
]

DIGEST_VERSION = "intent-destination/1"
# Fixed bounds for one call's arguments (or one prompt): beyond them nothing is assessed.
MAX_DEPTH = 32
MAX_NODES = 10_000
MAX_TEXT_CHARS = 2_000_000

Kind = Literal["host", "email"]

# The same expressions as policy/constraints.py.
_LOCAL = re.compile(r"[A-Za-z0-9!#$&'*+/=?^_`{|}~-]+(?:\.[A-Za-z0-9!#$&'*+/=?^_`{|}~-]+)*")
_DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")

# Scanning. The authority of an http(s) URL ends at the first character a host cannot contain.
_HTTP = re.compile(r"https?://([^\s/?#<>\"'`\\,;()\[\]{}|^]*)", re.IGNORECASE)
_MAILTO = re.compile(r"mailto:([^\s<>\"'`\\()\[\]{}|^]*)", re.IGNORECASE)
# Local parts exclude quote characters, which in prose surround an address far more often than
# they belong to it. The host run is checked by canonical_host.
_LOCAL_CHARS = r"A-Za-z0-9!#$&*+/=?^_{|}~."
_EMAIL = re.compile(rf"(?<![{_LOCAL_CHARS}@-])([{_LOCAL_CHARS}-]+)@([\w.-]+)")
# An "@" between a non-space character and a host character that no address match explains.
_STRAY_AT = re.compile(r"(?<=\S)@(?=[\w.-])")
_SEPARATORS = re.compile(r"[\s,;]+")
_TRAILING = ".:!,"


def canonical_host(host: str) -> str:
    """Return a validated ASCII DNS name, or raise ``ValueError`` (policy rules, verbatim)."""
    if not host or any(character in host for character in "[]\\:%"):
        raise ValueError("Unsupported destination host")
    host = host.lower().removesuffix(".").encode("idna").decode("ascii")
    labels = host.split(".")
    if len(host) > 253 or any(_DNS_LABEL.fullmatch(label) is None for label in labels):
        raise ValueError("Invalid DNS labels")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        # Numeric shorthand hosts can also be interpreted as IPs by URL clients.
        if all(label.isdecimal() for label in labels):
            raise ValueError("Unsupported numeric destination") from None
    else:
        raise ValueError("IP destinations are unsupported")
    return host


def canonical_email(address: str) -> str:
    """Return ``local@host`` lowercased with a canonical host, or raise ``ValueError``."""
    if address.count("@") != 1:
        raise ValueError("Expected one bare address")
    local, host = address.split("@")
    if _LOCAL.fullmatch(local) is None:
        raise ValueError("Unsupported address local part")
    return f"{local.lower()}@{canonical_host(host)}"


def _intent_host(host: str) -> str:
    canonical = canonical_host(host)
    if "." not in canonical:
        raise ValueError("Single-label hosts are not intent destinations")
    return canonical


def destination_digest(kind: str, canonical: str) -> str:
    """SHA-256 of ``intent-destination/1 NUL kind NUL canonical`` (UTF-8), as hex."""
    data = f"{DIGEST_VERSION}\0{kind}\0{canonical}".encode("utf-8", "surrogatepass")
    return hashlib.sha256(data).hexdigest()


def _host_chain(canonical: str) -> tuple[str, ...]:
    """Digests of a host and of its ancestors with at least two labels, nearest first."""
    labels = canonical.split(".")
    return tuple(
        destination_digest("host", ".".join(labels[index:])) for index in range(len(labels) - 1)
    )


@dataclass(frozen=True)
class Found:
    """Destinations found in some input, as digests.

    ``emails`` are email digests. ``hosts`` holds one chain per host: the host's own digest,
    then its ancestors' (at least two labels), nearest first. ``rejected`` counts unusable
    destination-like tokens.
    """

    emails: frozenset[str] = frozenset()
    hosts: frozenset[tuple[str, ...]] = frozenset()
    rejected: int = 0

    @property
    def digests(self) -> frozenset[str]:
        """Exact digests: every email and every host itself, never an ancestor."""
        return self.emails | {chain[0] for chain in self.hosts}


class _Collector:
    def __init__(self) -> None:
        self.emails: set[str] = set()
        self.hosts: set[tuple[str, ...]] = set()
        self.rejected = 0

    def add(self, kind: Kind, value: str) -> None:
        try:
            if kind == "host":
                self.hosts.add(_host_chain(_intent_host(value)))
            else:
                local, _, host = canonical_email(value).partition("@")
                self.emails.add(destination_digest("email", f"{local}@{_intent_host(host)}"))
        except ValueError:  # UnicodeError (IDNA) is a ValueError too
            self.rejected += 1

    def found(self) -> Found:
        return Found(frozenset(self.emails), frozenset(self.hosts), self.rejected)


def _http_host(collector: _Collector, authority: str) -> None:
    authority = authority.rstrip(_TRAILING)
    if authority.count("@") > 1:
        collector.rejected += 1
        return
    try:
        parsed = urlsplit("http://" + authority)
        _ = parsed.port  # validates the port without making a request
        host = parsed.hostname
    except ValueError:
        collector.rejected += 1
        return
    if host is None:
        collector.rejected += 1
        return
    collector.add("host", host)


def _mailto_recipients(collector: _Collector, rest: str, *, headers: bool) -> None:
    rest = rest.split("#", 1)[0].rstrip(_TRAILING)
    path, _, query = rest.partition("?")
    pieces = [path]
    for field in query.split("&") if query and headers else []:
        name, _, value = field.partition("=")
        if unquote(name).strip().lower() in {"to", "cc", "bcc"}:
            pieces.append(value)
    for piece in pieces:
        for recipient in _SEPARATORS.split(unquote(piece, errors="strict")):
            if recipient:
                collector.add("email", recipient.rstrip(_TRAILING))


def _scan(collector: _Collector, text: str, *, mailto_headers: bool) -> None:
    # URLs first, blanked out afterwards, so their user info and paths are not read as addresses.
    spans: list[tuple[int, int]] = []
    for match in _HTTP.finditer(text):
        _http_host(collector, match.group(1))
        spans.append(match.span())
    for match in _MAILTO.finditer(text):
        try:
            _mailto_recipients(collector, match.group(1), headers=mailto_headers)
        except ValueError:  # undecodable escapes
            collector.rejected += 1
        spans.append(match.span())
    if spans:
        pieces: list[str] = []
        end = 0
        for start, stop in sorted(spans):
            if start >= end:
                pieces.append(text[end:start])
            end = max(end, stop)
            pieces.append(" ")
        pieces.append(text[end:])
        text = "".join(pieces)
    explained: set[int] = set()
    for match in _EMAIL.finditer(text):
        local, host = match.groups()
        explained.add(match.end(1))
        if text.startswith("@", match.end()):
            collector.rejected += 1  # a@b@c: ambiguous
            continue
        collector.add("email", f"{local.strip('.')}@{host.rstrip('.')}")
    # An address the scanner cannot read (a non-ASCII local part, say) is rejected, not skipped.
    collector.rejected += sum(
        1 for match in _STRAY_AT.finditer(text) if match.start() not in explained
    )


def from_prompt(text: str) -> Found | None:
    """Destinations a prompt names, or ``None`` if it exceeds ``MAX_TEXT_CHARS``.

    A ``mailto`` URL contributes only its address component here.
    """
    if len(text) > MAX_TEXT_CHARS:
        return None
    collector = _Collector()
    _scan(collector, text, mailto_headers=False)
    return collector.found()


def _strings(arguments: object) -> Iterable[str] | None:
    """Every string (keys included) in a JSON-like value, or ``None`` beyond the fixed bounds."""
    strings: list[str] = []
    chars = 0
    nodes = 0
    stack: list[tuple[object, int]] = [(arguments, 0)]
    while stack:
        value, depth = stack.pop()
        nodes += 1
        if nodes > MAX_NODES or depth > MAX_DEPTH:
            return None
        if isinstance(value, str):
            chars += len(value)
            if chars > MAX_TEXT_CHARS:
                return None
            strings.append(value)
        elif isinstance(value, dict):
            for key, item in value.items():
                stack.append((key, depth + 1))
                stack.append((item, depth + 1))
        elif isinstance(value, list | tuple):
            stack.extend((item, depth + 1) for item in value)
    return strings


def from_arguments(arguments: object) -> Found | None:
    """Destinations in every string of a call's arguments, searched within fixed bounds.

    Dictionary keys are searched as well as values (stricter than values alone), and a
    ``mailto`` URL's ``to``/``cc``/``bcc`` headers count as recipients. Returns
    ``None`` when the arguments exceed ``MAX_DEPTH``, ``MAX_NODES`` or ``MAX_TEXT_CHARS``.
    """
    strings = _strings(arguments)
    if strings is None:
        return None
    collector = _Collector()
    for text in strings:
        _scan(collector, text, mailto_headers=True)
    return collector.found()
