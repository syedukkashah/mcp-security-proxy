"""Fail-closed string constraints, independent of transport and the filesystem.

Path containment is purely lexical: symlinks are not resolved or inspected. A
deployment must ensure an allowed directory cannot redirect access through links.
Windows mode folds only ASCII A-Z; every non-ASCII character compares exactly.
The exact NTFS upcase table is not modeled: non-ASCII case variants can fail
closed. Unicode casefolding or normalization would equate distinct path names.
The path mode is explicit, so tests behave the same on every OS.

Destination grammar is intentionally limited: whitespace/comma/semicolon-separated
bare dot-atom addresses, display names followed by <address>, HTTP/HTTPS URLs, and
mailto URIs. URI-internal separators should be percent-encoded in mailto. Every
recipient in the mailto path and to/cc/bcc headers is checked after one decoding
pass. Other headers may not contain addresses or URLs. Unsupported tokens, IP
literals, backslashes and ambiguous encodings fail closed. Hostnames and allowlist
entries share lowercase, single-trailing-dot removal and built-in IDNA encoding.
"""

from __future__ import annotations

import ipaddress
import ntpath
import re
from pathlib import Path
from urllib.parse import SplitResult, unquote, urlsplit

from mcp_security_proxy.policy.model import Constraint

REGEX_INPUT_LIMIT = 10_000
_LOCAL = re.compile(r"[A-Za-z0-9!#$&'*+/=?^_`{|}~-]+(?:\.[A-Za-z0-9!#$&'*+/=?^_`{|}~-]+)*")
_DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_DISPLAY = re.compile(r"([^,;<>]*)<([^<>]*)>")
_SEPARATORS = re.compile(r"[\s,;]+")
_BAD_ESCAPE = re.compile(r"%(?![0-9a-fA-F]{2})")
_HEADER = re.compile(r"[A-Za-z][A-Za-z0-9-]*")
_LexicalPath = tuple[str, tuple[str, ...]]
_ASCII_LOWER = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")


def _normalize(
    value: str, *, windows: bool, base: _LexicalPath | None = None
) -> _LexicalPath | None:
    if not value or "\0" in value:
        return None
    text = value.replace("\\", "/") if windows else value
    drive, tail = ntpath.splitdrive(text) if windows else ("", text)
    if windows and drive.startswith("//"):
        # Device namespaces are not ordinary UNC shares. Do not guess their semantics.
        share = drive[2:].split("/")
        if len(share) != 2 or any(part in ("", ".", "..", "?") for part in share):
            return None
    if drive and not drive.startswith("//") and not tail.startswith("/"):
        return None  # C:foo depends on a per-drive current directory.
    absolute = tail.startswith("/") or drive.startswith("//")
    if absolute:
        anchor = drive or (base[0] if windows and base is not None else "")
        components: list[str] = []
        floor = 0
    else:
        if base is None:
            return None
        anchor, parts = base
        components = list(parts)
        floor = len(components)  # Relative paths cannot climb out of the working root.
    for part in tail.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            if len(components) <= floor:
                return None
            components.pop()
        else:
            components.append(part)
    if windows:
        return anchor.translate(_ASCII_LOWER), tuple(
            part.translate(_ASCII_LOWER) for part in components
        )
    return anchor, tuple(components)


def _inside_prefix(value: str, prefixes: list[str], root: Path, windows: bool) -> bool:
    cwd = _normalize(Path.cwd().as_posix(), windows=windows)
    base = _normalize(root.as_posix(), windows=windows, base=cwd)
    if base is None:
        return False
    path = _normalize(value, windows=windows, base=base)
    if path is None:
        return False
    for prefix in prefixes:
        allowed = _normalize(prefix, windows=windows, base=base)
        if (
            allowed is not None
            and path[0] == allowed[0]
            and path[1][: len(allowed[1])] == allowed[1]
        ):
            return True
    return False


def _canonical_host(host: str) -> str:
    """Return a validated ASCII DNS name, or reject the unsupported destination."""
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


def _address_host(address: str) -> str:
    if address.count("@") != 1:
        raise ValueError("Expected one bare address")
    local, host = address.split("@")
    if _LOCAL.fullmatch(local) is None:
        raise ValueError("Unsupported address local part")
    return _canonical_host(host)


def _destination_tokens(value: str) -> list[str]:
    """Extract display addresses without silently dropping another destination."""
    pieces: list[str] = []
    end = 0
    for match in _DISPLAY.finditer(value):
        display_name, address = match.groups()
        if any(character in display_name for character in "@:%"):
            raise ValueError("Ambiguous display name")
        address = address.strip()
        _address_host(address)
        pieces.extend((value[end : match.start()], " " + address + " "))
        end = match.end()
    pieces.append(value[end:])
    text = "".join(pieces)
    if "<" in text or ">" in text:
        raise ValueError("Malformed display address")
    return [token for token in _SEPARATORS.split(text) if token]


def _decode_mailto_piece(value: str) -> str:
    if _BAD_ESCAPE.search(value):
        raise ValueError("Malformed mailto escape")
    decoded = unquote(value, encoding="utf-8", errors="strict")
    # Reject residual escapes instead of silently performing a second decode.
    if any(character in decoded for character in "%\\") or any(
        ord(character) < 32 or ord(character) == 127 for character in decoded
    ):
        raise ValueError("Ambiguous mailto encoding")
    return decoded


def _recipient_hosts(value: str) -> list[str]:
    recipients = [part for part in _SEPARATORS.split(value) if part]
    if not recipients:
        raise ValueError("Empty mailto recipients")
    return [_address_host(recipient) for recipient in recipients]


def _mailto_hosts(parsed: SplitResult) -> list[str]:
    if parsed.netloc or parsed.fragment:
        raise ValueError("Unsupported mailto authority or fragment")
    path = _decode_mailto_piece(parsed.path)
    hosts = _recipient_hosts(path) if path else []
    for field in parsed.query.split("&") if parsed.query else []:
        name, separator, value = field.partition("=")
        name = _decode_mailto_piece(name)
        value = _decode_mailto_piece(value)
        if not separator or _HEADER.fullmatch(name) is None:
            raise ValueError("Malformed mailto header")
        if name.lower() in {"to", "cc", "bcc"}:
            hosts.extend(_recipient_hosts(value))
        elif "@" in value or "://" in value:
            raise ValueError("Address in unsupported mailto header")
    return hosts


def _token_hosts(token: str) -> list[str]:
    parsed = urlsplit(token)
    if parsed.scheme.lower() == "mailto":
        if "#" in token:
            raise ValueError("Mailto fragments are unsupported")
        return _mailto_hosts(parsed)
    if "%" in token:
        raise ValueError("Escapes outside mailto are unsupported")
    if parsed.scheme.lower() in {"http", "https"}:
        if not parsed.netloc or parsed.netloc.count("@") > 1 or parsed.username == "":
            raise ValueError("Malformed URL authority")
        # Access validates the numeric port and its range without making a request.
        _ = parsed.port
        if parsed.netloc.endswith(":") or parsed.hostname is None:
            raise ValueError("Malformed URL host or port")
        return [_canonical_host(parsed.hostname)]
    if parsed.scheme:
        raise ValueError("Unsupported destination scheme")
    return [_address_host(token)]


def _domains_allowed(value: str, domains: list[str]) -> bool:
    if "\\" in value or any(
        (ord(character) < 32 and not character.isspace()) or ord(character) == 127
        for character in value
    ):
        return False
    try:
        allowed = [_canonical_host(domain) for domain in domains]
        hosts = [host for token in _destination_tokens(value) for host in _token_hosts(token)]
    except ValueError:
        # Unicode encoding/decoding failures also inherit ValueError.
        return False
    return bool(hosts) and all(
        any(host == domain or host.endswith("." + domain) for domain in allowed) for host in hosts
    )


def constraint_satisfied(
    constraint: Constraint, value: object, *, root: Path, windows_paths: bool
) -> bool:
    """Return False for missing/non-string values and any failed constraint."""
    if not isinstance(value, str):
        return False
    values = constraint.values or []
    match constraint.kind:
        case "path_prefix":
            return _inside_prefix(value, values, root, windows_paths)
        case "allowed_values":
            return value in values
        case "denied_regex":
            return not any(re.search(pattern, value[:REGEX_INPUT_LIMIT]) for pattern in values)
        case "domain_allowlist":
            return _domains_allowed(value, values)
        case "max_length":
            return constraint.limit is not None and len(value) <= constraint.limit
