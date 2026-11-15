"""Text normalization for the router's indicator detectors (ADR-0008).

Used for chat markers, phrases, encoded runs and URLs (bidirectional controls and zero-width
characters are detected on the raw text, because they are the signal):

1. NFKD, which applies the NFKC compatibility mappings (full-width, mathematical, circled and
   other variants become plain letters) but keeps accents as separate combining marks;
2. invisible format characters are deleted and line separators become newlines;
3. a small homoglyph table maps Cyrillic and Greek look-alike letters to Latin;
4. combining marks are deleted, so accented look-alikes match their base letters.

``folded_form`` case-folds that result; ``words_form`` turns every run of non-word characters
into one space, so phrase matching tolerates case, whitespace and punctuation between words.

Every step is linear in the input (see ``_nfkd`` for the one that needed care). Non-ASCII
characters are built from code points with ``chr`` so this source stays ASCII.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterable

__all__ = ["base_form", "char_class", "chars", "folded_form", "span", "words_form"]


def chars(*code_points: int) -> str:
    """The characters for the given code points."""
    return "".join(map(chr, code_points))


def span(first: int, last: int) -> str:
    """All characters from ``first`` to ``last`` inclusive."""
    return chars(*range(first, last + 1))


def char_class(ranges: Iterable[tuple[int, int]]) -> str:
    """A regex character class for inclusive code point ranges (none are regex metacharacters)."""
    return "[" + "".join(f"{chr(lo)}-{chr(hi)}" if lo != hi else chr(lo) for lo, hi in ranges) + "]"


# Invisible format characters deleted before marker and phrase matching (they would otherwise
# split a word or token): soft hyphen, Arabic letter mark, Mongolian vowel separator, zero-width
# and directional marks and controls, invisible operators, deprecated format controls, the BOM,
# variation selectors and tag characters.
_FORMAT_DELETE_RANGES: tuple[tuple[int, int], ...] = (
    (0x00AD, 0x00AD),
    (0x061C, 0x061C),
    (0x180E, 0x180E),
    (0x200B, 0x200F),
    (0x202A, 0x202E),
    (0x2060, 0x2064),
    (0x2066, 0x206F),
    (0xFE00, 0xFE0F),
    (0xFEFF, 0xFEFF),
    (0xE0000, 0xE007F),
    (0xE0100, 0xE01EF),
)
# CR, VT, FF, NEL, LINE SEPARATOR, PARAGRAPH SEPARATOR become LF, so "^" sees every line start.
_LINE_BREAKS = chars(0x0D, 0x0B, 0x0C, 0x85, 0x2028, 0x2029)

# Look-alike letters mapped to Latin, as (code points, Latin letters) of equal length.
_HOMOGLYPHS: tuple[tuple[tuple[int, ...], str], ...] = (
    # Cyrillic lower case: a ve ie ka em en o er es te u ha i je dze komi-de shha palochka qa we
    (
        (0x0430, 0x0432, 0x0435, 0x043A, 0x043C, 0x043D, 0x043E, 0x0440, 0x0441, 0x0442,
         0x0443, 0x0445, 0x0456, 0x0458, 0x0455, 0x0501, 0x04BB, 0x04CF, 0x051B, 0x051D),
        "abekmhopctyxijsdhlqw",
    ),
    # Cyrillic upper case, same letters
    (
        (0x0410, 0x0412, 0x0415, 0x041A, 0x041C, 0x041D, 0x041E, 0x0420, 0x0421, 0x0422,
         0x0423, 0x0425, 0x0406, 0x0408, 0x0405, 0x0500, 0x04BA, 0x04C0, 0x051A, 0x051C),
        "ABEKMHOPCTYXIJSDHIQW",
    ),
    # Greek lower case: alpha epsilon iota kappa nu omicron rho tau upsilon chi
    (
        (0x03B1, 0x03B5, 0x03B9, 0x03BA, 0x03BD, 0x03BF, 0x03C1, 0x03C4, 0x03C5, 0x03C7),
        "aeikvoptux",
    ),
    # Greek upper case: alpha beta epsilon zeta eta iota kappa mu nu omicron rho tau upsilon chi
    (
        (0x0391, 0x0392, 0x0395, 0x0396, 0x0397, 0x0399, 0x039A, 0x039C, 0x039D, 0x039F,
         0x03A1, 0x03A4, 0x03A5, 0x03A7),
        "ABEZHIKMNOPTYX",
    ),
    # Latin dotless i, script g, alpha
    ((0x0131, 0x0261, 0x0251), "iga"),
)  # fmt: skip

_TRANSLATE: dict[int, str | None] = {
    cp: None for lo, hi in _FORMAT_DELETE_RANGES for cp in range(lo, hi + 1)
}
_TRANSLATE.update({ord(ch): "\n" for ch in _LINE_BREAKS})
for _code_points, _latin in _HOMOGLYPHS:
    _TRANSLATE.update(dict(zip(_code_points, _latin, strict=True)))

# Combining diacritical marks, their extensions and supplements, marks for symbols and half
# marks (U+034F COMBINING GRAPHEME JOINER is in the first block).
_COMBINING_RE = re.compile(
    char_class(
        ((0x0300, 0x036F), (0x1AB0, 0x1AFF), (0x1DC0, 0x1DFF), (0x20D0, 0x20FF), (0xFE20, 0xFE2F))
    )
)
_NON_WORD_RE = re.compile(r"[\W_]+")

# The only code points whose NFKD form is longer than 4 characters (Unicode 15.0): squared and
# parenthesized Korean and Japanese words and two Arabic ligatures, up to 18 characters each.
# None decomposes to ASCII, so none can form a marker, phrase, URL or encoded run. They become a
# space before normalization, which caps the expansion at 4 characters per input character.
_HEAVY_RE = re.compile(
    char_class(
        (
            (0x321D, 0x321E), (0x327C, 0x327C), (0x3300, 0x3300), (0x3302, 0x3302),
            (0x3304, 0x3304), (0x3307, 0x3307), (0x3313, 0x3313), (0x3315, 0x3317),
            (0x3319, 0x331A), (0x3320, 0x3321), (0x332B, 0x332B), (0x332D, 0x332E),
            (0x3332, 0x3332), (0x3334, 0x3334), (0x3336, 0x3336), (0x333B, 0x333B),
            (0x333D, 0x333D), (0x3340, 0x3340), (0x3347, 0x3347), (0x334A, 0x334A),
            (0x334C, 0x334C), (0x3354, 0x3354), (0x3356, 0x3356), (0x33AE, 0x33AF),
            (0xFDFA, 0xFDFB),
        )
    )
)  # fmt: skip

# CPython's NFKD grows its output buffer in small fixed steps and sorts combining marks with an
# insertion sort, so one call is quadratic on long expanding inputs or long runs of marks.
# Normalizing fixed-size chunks bounds both per chunk. A split can only change the order of
# combining marks across a chunk boundary, and marks never take part in a match.
_NFKD_CHUNK = 128


def _nfkd(text: str) -> str:
    text = _HEAVY_RE.sub(" ", text)
    if unicodedata.is_normalized("NFKD", text):  # a linear quick check for NFKD
        return text
    return "".join(
        unicodedata.normalize("NFKD", text[start : start + _NFKD_CHUNK])
        for start in range(0, len(text), _NFKD_CHUNK)
    )


def base_form(text: str) -> str:
    """Compatibility-normalized, case-preserving form used by the marker and run detectors."""
    if text.isascii():
        return text.translate(_TRANSLATE)  # only line breaks can change
    return _COMBINING_RE.sub("", _nfkd(text).translate(_TRANSLATE))


def folded_form(base: str) -> str:
    """Case-folded form of ``base_form`` (case folding can add combining marks, e.g. for U+0130)."""
    folded = base.casefold()
    return folded if folded.isascii() else _COMBINING_RE.sub("", folded)


def words_form(folded: str) -> str:
    """Every run of non-word characters becomes one space, with a space at each end."""
    return " " + _NON_WORD_RE.sub(" ", folded) + " "
