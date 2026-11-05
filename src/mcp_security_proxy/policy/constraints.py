"""Fail-closed string constraints, independent of transport and the filesystem.

Path containment is purely lexical: symlinks are not resolved or inspected. A
deployment must ensure an allowed directory cannot redirect access through links.
Windows mode folds only ASCII A-Z; every non-ASCII character compares exactly.
The exact NTFS upcase table is not modeled: non-ASCII case variants can fail
closed. Unicode casefolding or normalization would equate distinct path names.
The path mode is explicit, so tests behave the same on every OS.
"""

from __future__ import annotations

import ntpath
import re
from pathlib import Path
from urllib.parse import urlsplit

from mcp_security_proxy.policy.model import Constraint

REGEX_INPUT_LIMIT = 10_000
_EMAIL = re.compile(r"[\w.!#$%&'*+/=?^`{|}~-]+@([\w.-]+)")
_URL = re.compile(r"\b[A-Za-z][A-Za-z0-9+.-]*:[^\s<>\"']+")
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


def _domains_allowed(value: str, domains: list[str]) -> bool:
    hosts = [match.group(1) for match in _EMAIL.finditer(value)]
    for match in _URL.finditer(value):
        token = match.group().rstrip(".,;!?)>}")
        try:
            host = urlsplit(token).hostname
        except ValueError:
            return False
        if host is not None:
            hosts.append(host)
    allowed = [domain.lower().rstrip(".") for domain in domains if domain.rstrip(".")]
    return bool(hosts) and all(
        any(
            host.lower().rstrip(".") == d or host.lower().rstrip(".").endswith("." + d)
            for d in allowed
        )
        for host in hosts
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
