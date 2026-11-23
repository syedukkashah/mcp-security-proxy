"""The typed approval code (ADR-0011 section 6).

Six characters from an alphabet without look-alikes, drawn with ``secrets``. An answer has
ASCII whitespace stripped and ASCII letters upper-cased, must then be six characters from the
alphabet, and is compared in constant time. No Unicode normalization or look-alike
substitution. The code prevents empty or default acceptance; it is not a secret from the
client, but it is never logged.
"""

from __future__ import annotations

import hmac
import secrets

__all__ = ["ALPHABET", "CODE_LENGTH", "code_matches", "new_code"]

# Without 0/O/Q/D, 1/I/L, 2/Z, 5/S, 8/B and G (6 stays: one side of a pair is enough).
ALPHABET = "ACEFHJKMNPRTUVWXY34679"
CODE_LENGTH = 6
# Longer answers are refused before any normalization, so a huge value costs nothing.
_MAX_ANSWER_CHARS = 64
_ASCII_WHITESPACE = " \t\n\r\x0b\x0c"
_ALPHABET_SET = frozenset(ALPHABET)


def new_code() -> str:
    """Return a fresh random code of ``CODE_LENGTH`` characters from ``ALPHABET``."""
    return "".join(secrets.choice(ALPHABET) for _ in range(CODE_LENGTH))


def code_matches(expected: str, answer: object) -> bool:
    """Whether ``answer`` is ``expected`` after ASCII trimming and case folding; never raises.

    Only ASCII strings are normalized, so no Unicode whitespace or case mapping (for example
    a ligature upper-casing to two ASCII letters) can turn another value into the code.
    """
    if not isinstance(answer, str) or len(answer) > _MAX_ANSWER_CHARS or not answer.isascii():
        return False
    normalized = answer.strip(_ASCII_WHITESPACE).upper()
    if len(normalized) != CODE_LENGTH or not set(normalized) <= _ALPHABET_SET:
        return False
    return hmac.compare_digest(normalized.encode("ascii"), expected.encode("ascii"))
