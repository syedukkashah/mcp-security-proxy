"""Canonical JSON for structured tool output (ADR-0006 section 5, P2-08 finding F1).

One definition, used for three things that must agree byte for byte: the duplicate check
between a result's text and its ``structuredContent``, the text the transport appends when the
structured part is not a duplicate, and the ``structured_content`` digest in telemetry.
"""

from __future__ import annotations

import json

from pydantic import JsonValue

__all__ = ["canonical_json", "lenient_json"]


def canonical_json(value: JsonValue) -> str:
    """Serialize ``value`` canonically: sorted keys, compact separators, no ASCII escaping.

    Strict: NaN and Infinity are refused, because they are not JSON. Raises ``ValueError``
    (NaN, Infinity or a circular structure), ``RecursionError`` (too deeply nested) or
    ``TypeError`` (a value JSON cannot represent).
    """
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    )


def lenient_json(value: JsonValue) -> str | None:
    """``canonical_json``, else the same with NaN and Infinity allowed, else ``None``.

    Never raises. A malicious server can send NaN or Infinity in ``structuredContent``, so the
    proxy must not lose a result (or fail closed into a block) because of them.
    """
    try:
        return canonical_json(value)
    except (ValueError, RecursionError, TypeError):
        pass
    try:
        return json.dumps(
            value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=True
        )
    except (ValueError, RecursionError, TypeError):
        return None
