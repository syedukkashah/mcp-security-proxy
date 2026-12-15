"""Tool-name collision and lookalike detection (ADR-0021 sections 3 and 4).

Pure logic: no I/O, no logging. The pipeline supplies the recorded pins and applies the
verdicts. Results carry only a finding kind, never the matched name: an attacker-chosen name
must not be echoed into events or logs.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from enum import StrEnum

from mcp_security_proxy.core.models import PinnedTool

__all__ = [
    "MIN_FUZZY_LENGTH",
    "NamespaceKind",
    "classify_names",
    "fold",
    "is_lookalike",
    "lookalikes_of",
]

# A distance-1 match needs both folded names at least this long: short names are too dense.
MIN_FUZZY_LENGTH = 5

_SEPARATORS = str.maketrans("", "", "._-")
_CONFUSABLES = str.maketrans({"0": "o", "1": "l", "i": "l", "5": "s"})


class NamespaceKind(StrEnum):
    """Kind of namespace finding; the value is the reason code."""

    COLLISION = "namespace.collision"
    LOOKALIKE = "namespace.lookalike"


def fold(name: str) -> str:
    """Fold a name to its comparison form (ADR-0021 section 3).

    Lowercase, drop ``.``, ``_`` and ``-``, map ``rn`` to ``m`` and ``vv`` to ``w``, then map
    the confusable characters ``0``, ``1``, ``i`` and ``5``.
    """
    text = name.lower().translate(_SEPARATORS).replace("rn", "m").replace("vv", "w")
    return text.translate(_CONFUSABLES)


def _within_one_edit(a: str, b: str) -> bool:
    """Whether the Damerau-Levenshtein distance of ``a`` and ``b`` is at most 1."""
    if a == b:
        return True
    if abs(len(a) - len(b)) > 1:
        return False
    if len(a) > len(b):
        a, b = b, a
    # Skip the common prefix; the first difference decides which single edit could fix it.
    index = 0
    while index < len(a) and a[index] == b[index]:
        index += 1
    if len(a) == len(b):
        if a[index + 1 :] == b[index + 1 :]:
            return True  # one substitution
        return (
            a[index + 2 :] == b[index + 2 :]
            and a[index] == b[index + 1]
            and (a[index + 1] == b[index])
        )  # one adjacent transposition
    return a[index:] == b[index + 1 :]  # one insertion


def is_lookalike(a: str, b: str) -> bool:
    """Whether two different names are lookalikes of each other (ADR-0021 section 3)."""
    if a == b:
        return False
    folded_a, folded_b = fold(a), fold(b)
    if folded_a == folded_b:
        return True
    if min(len(folded_a), len(folded_b)) < MIN_FUZZY_LENGTH:
        return False
    return _within_one_edit(folded_a, folded_b)


def classify_names(
    server_id: str, names: Iterable[str], pins: Sequence[PinnedTool]
) -> dict[str, NamespaceKind]:
    """Find the namespace finding of each name listed by ``server_id``.

    A name is compared with the pins of other servers only. It has a finding only when a
    matching pin is not newer than the name's own pin: the newer side is affected, the older
    side never is, and a tie affects both sides (fail closed). A name without an own pin has no known age and
    counts as newest, so it fails closed. An exact collision outranks a lookalike. Names without a finding are
    omitted from the result.
    """
    own = {pin.tool_name: pin.first_seen for pin in pins if pin.server_id == server_id}
    others = [pin for pin in pins if pin.server_id != server_id]
    findings: dict[str, NamespaceKind] = {}
    for name in names:
        first_seen = own.get(name)
        kind: NamespaceKind | None = None
        for pin in others:
            if first_seen is not None and pin.first_seen > first_seen:
                continue
            if pin.tool_name == name:
                kind = NamespaceKind.COLLISION
                break
            if is_lookalike(name, pin.tool_name):
                kind = NamespaceKind.LOOKALIKE
        if kind is not None:
            findings[name] = kind
    return findings


def lookalikes_of(names: Iterable[str]) -> Mapping[str, tuple[str, ...]]:
    """Map each configured server name to the other names it is a lookalike of.

    Used by ``discover`` and ``status`` (ADR-0021 section 4). Report-only. Names with no
    match are omitted; matches are sorted.
    """
    unique = sorted(set(names))
    result: dict[str, tuple[str, ...]] = {}
    for name in unique:
        matches = tuple(other for other in unique if is_lookalike(name, other))
        if matches:
            result[name] = matches
    return result
