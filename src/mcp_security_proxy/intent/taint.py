"""Outgoing secret-value taint (ADR-0022): remember secret-shaped values from tool results.

The ledger holds HMAC-SHA-256 digests under a per-session random key, never values. The same
closed detector set runs on tool results (recording) and on call arguments (matching), so the
two sides cut identical spans. Everything here is bounded by the destination extractor's
limits and fails closed: input beyond a bound, or a full ledger, latches ``incomplete`` and
from then on every outgoing candidate counts as a match. Nothing returned or raised carries a
value, a digest or argument text.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import math
import re
import secrets
from collections import Counter
from collections.abc import Iterator
from urllib.parse import unquote

from mcp_security_proxy.core import SecretEcho, ToolResult
from mcp_security_proxy.intent.destinations import MAX_DEPTH, MAX_NODES, MAX_TEXT_CHARS

__all__ = [
    "DEFAULT_CAPACITY",
    "KIND_ASSIGNMENT",
    "KIND_CREDENTIAL",
    "KIND_ENTROPY",
    "MAX_CAPACITY",
    "SecretLedger",
    "candidates",
]

DEFAULT_CAPACITY = 4096
MAX_CAPACITY = 16384

KIND_CREDENTIAL = "credential"  # a known credential format
KIND_ASSIGNMENT = "assignment"  # a value assigned to a secret-like name
KIND_ENTROPY = "high_entropy"  # a long random-looking token

_PEM_BODY_CHARS = 16384
_PEM = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(?P<body>[A-Za-z0-9+/=\s]{1,"
    + str(_PEM_BODY_CHARS)
    + r"})(?:-----END [A-Z0-9 ]*PRIVATE KEY-----)?"
)
_BOUNDARY = r"(?<![A-Za-z0-9_-])"
_CREDENTIAL = re.compile(
    _BOUNDARY
    + r"(?:"
    + r"gh[pousr]_[A-Za-z0-9]{20,255}"
    + r"|github_pat_[A-Za-z0-9_]{20,255}"
    + r"|sk-[A-Za-z0-9_-]{20,255}"
    + r"|xox[abprs]-[A-Za-z0-9-]{10,255}"
    + r"|(?:AKIA|ASIA)[A-Z0-9]{16}"
    + r"|AIza[A-Za-z0-9_-]{35}"
    + r"|glpat-[A-Za-z0-9_-]{20,255}"
    + r"|eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}"
    + r")(?![A-Za-z0-9_-])"
)
_ASSIGNMENT = re.compile(
    r"(?i:password|passwd|secret|token|api_key|apikey|authorization)[\"']?\s*[:=]\s*"
    r"(?:(?i:bearer|basic|token)\s+)?[\"']?(?P<value>[^\s\"'`,;&<>()\[\]{}]{8,})"
)
_RUN = re.compile(r"(?<![A-Za-z0-9+/_=-])[A-Za-z0-9+/_=-]{24,}(?![A-Za-z0-9+/_=-])")
_MIN_ENTROPY = 4.0
# An encoded value often follows ``=`` (a query string), so ``=`` may precede the run.
_BASE64_RUN = re.compile(r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{16,}={0,2}(?![A-Za-z0-9+/_=-])")
_HEX_RUN = re.compile(r"(?<![0-9A-Za-z])(?:[0-9A-Fa-f]{2}){8,}(?![0-9A-Za-z])")


def _entropy(text: str) -> float:
    size = len(text)
    return -sum(n / size * math.log2(n / size) for n in Counter(text).values())


# A path or URL segment is plain words (``OrgName``, ``issues``, ``v2``) or a number. Random
# base64 almost never splits into such pieces, so one stray segment cannot hide a secret.
_WORD = re.compile(r"(?:[A-Z][a-z]+|[a-z]+)+[0-9]{0,3}")
_NUMBER = re.compile(r"[0-9]{1,16}")


def _path_like(run: str) -> bool:
    """A run whose every ``/``, ``-`` or ``_`` piece is a plain word or number, over 2+ slashes."""
    segments = run.split("/")
    if len(segments) < 3:
        return False
    return all(
        _WORD.fullmatch(piece) or _NUMBER.fullmatch(piece)
        for segment in segments
        for piece in re.split(r"[-_]", segment)
        if piece
    )


def _high_entropy(run: str) -> bool:
    if _path_like(run):
        return False
    classes = (
        any(c.isupper() for c in run)
        + any(c.islower() for c in run)
        + any(c.isdigit() for c in run)
    )
    return classes >= 3 and _entropy(run) >= _MIN_ENTROPY


def candidates(text: str) -> Iterator[tuple[str, str]]:
    """Secret-shaped spans of ``text`` as ``(kind, value)``; the one detector set.

    PEM bodies are returned with whitespace removed, so a re-wrapped key still matches, and
    are not scanned again by the generic detector.
    """
    scan = text
    for pem in _PEM.finditer(text):
        body = "".join(pem.group("body").split())
        if body:
            yield KIND_CREDENTIAL, body
        scan = scan[: pem.start()] + " " * (pem.end() - pem.start()) + scan[pem.end() :]
    for match in _CREDENTIAL.finditer(scan):
        yield KIND_CREDENTIAL, match.group()
    for match in _ASSIGNMENT.finditer(scan):
        yield KIND_ASSIGNMENT, match.group("value")
    for match in _RUN.finditer(scan):
        if _high_entropy(match.group()):
            yield KIND_ENTROPY, match.group()


def _decoded_layers(text: str) -> Iterator[str]:
    """One decoded layer of each percent, base64, base64url and hex run in ``text``."""
    if "%" in text:
        yield unquote(text)
    for run in _HEX_RUN.finditer(text):
        yield from _utf8(bytes.fromhex(run.group()))
    for run in _BASE64_RUN.finditer(text):
        raw = run.group().rstrip("=")
        raw += "=" * (-len(raw) % 4)
        urlsafe = "-" in raw or "_" in raw
        if urlsafe and ("+" in raw or "/" in raw):
            continue
        try:
            data = (base64.urlsafe_b64decode if urlsafe else base64.b64decode)(raw)
        except (binascii.Error, ValueError):
            continue
        yield from _utf8(data)


def _utf8(data: bytes) -> Iterator[str]:
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return
    if "\x00" not in text:
        yield text


def _strings(value: object) -> list[str] | None:
    """Every string, dictionary keys included, or ``None`` beyond the extractor's bounds."""
    found: list[str] = []
    chars = nodes = 0
    stack: list[tuple[object, int]] = [(value, 0)]
    while stack:
        item, depth = stack.pop()
        nodes += 1
        if nodes > MAX_NODES or depth > MAX_DEPTH:
            return None
        if isinstance(item, str):
            chars += len(item)
            if chars > MAX_TEXT_CHARS:
                return None
            found.append(item)
        elif isinstance(item, dict):
            for key, child in item.items():
                stack.append((key, depth + 1))
                stack.append((child, depth + 1))
        elif isinstance(item, list | tuple):
            stack.extend((child, depth + 1) for child in item)
    return found


class SecretLedger:
    """HMAC digests of secret-shaped values seen in one session's tool results."""

    def __init__(self, capacity: int = DEFAULT_CAPACITY) -> None:
        if isinstance(capacity, bool) or not 1 <= capacity <= MAX_CAPACITY:
            raise ValueError(f"taint capacity must be 1 to {MAX_CAPACITY}")
        self._capacity = capacity
        self._key = secrets.token_bytes(32)
        self._digests: set[bytes] = set()
        self._incomplete = False

    @property
    def incomplete(self) -> bool:
        """Whether the ledger can no longer show that a value did not come from a result."""
        return self._incomplete

    def _digest(self, value: str) -> bytes:
        return hmac.new(self._key, value.encode("utf-8"), hashlib.sha256).digest()

    def record(self, result: ToolResult) -> bool:
        """Remember the secret-shaped values of ``result``; ``True`` if this latched ``incomplete``.

        Never raises: any failure latches, because an unrecorded value cannot be checked later.
        """
        if self._incomplete:
            return False
        try:
            if len(result.items) > MAX_NODES:
                raise OverflowError
            texts = _strings([[(item.text, item.uri) for item in result.items], result.structured])
            if texts is None:
                raise OverflowError
            staged = {self._digest(value) for text in texts for _, value in candidates(text)}
            if len(self._digests | staged) > self._capacity:
                raise OverflowError
        except Exception:
            self._incomplete = True
            return True
        self._digests |= staged
        return False

    def echo(self, arguments: object) -> SecretEcho | None:
        """The first outgoing candidate that matches the ledger, or ``None``.

        Scans every string of ``arguments`` and one decoded layer of each encoded run. Once
        ``incomplete``, any candidate matches; arguments beyond the bounds match as well.
        """
        try:
            texts = _strings(arguments)
            if texts is None:
                return SecretEcho(kind=KIND_ENTROPY, ledger_full=self._incomplete)
            decoded: list[str] = []
            budget = MAX_TEXT_CHARS
            for text in texts:
                for layer in _decoded_layers(text):
                    budget -= len(layer)
                    if budget < 0:
                        return SecretEcho(kind=KIND_ENTROPY, ledger_full=self._incomplete)
                    decoded.append(layer)
            for text in (*texts, *decoded):
                for kind, value in candidates(text):
                    if self._incomplete or self._digest(value) in self._digests:
                        return SecretEcho(kind=kind, ledger_full=self._incomplete)
        except Exception:
            return SecretEcho(kind=KIND_ENTROPY, ledger_full=self._incomplete)
        return None
