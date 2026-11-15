"""Deterministic indicator detectors for the adaptive router (ADR-0008).

Each detector answers only whether it fired. No matched text is returned, stored or logged.

Time is bounded and linear in the input: every scan is a set test, a C-level normalization or
translation, or a regular expression without nested quantifiers. The repeat that could rescan a
run (base64 or hex runs) is anchored with a one-character lookbehind, so only the first
character of a run can start a match.

Normalization is in ``normalize``. Non-ASCII characters are built from code points with
``chr`` so this source stays ASCII.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass

from mcp_security_proxy.core import ImpactClass
from mcp_security_proxy.router.normalize import (
    base_form,
    char_class,
    folded_form,
    span,
    words_form,
)

__all__ = [
    "BIDI_CONTROLS",
    "ENCODED_RUN_MIN",
    "PHRASE_PATTERNS",
    "ZERO_WIDTH",
    "Indicators",
    "has_bidi_control",
    "has_chat_token",
    "has_encoded_run",
    "has_override_phrase",
    "has_role_label",
    "has_tag_character",
    "has_url_or_email",
    "has_zero_width",
    "scan",
]

# --------------------------------------------------------------------------- code points

# LRE RLE PDF LRO RLO (U+202A-U+202E) and LRI RLI FSI PDI (U+2066-U+2069).
BIDI_CONTROLS: frozenset[str] = frozenset(span(0x202A, 0x202E) + span(0x2066, 0x2069))

ZWJ = chr(0x200D)
_ZERO_WIDTH_RANGES = ((0x200B, 0x200D), (0x2060, 0x2064), (0xFEFF, 0xFEFF))
ZERO_WIDTH: frozenset[str] = frozenset("".join(span(lo, hi) for lo, hi in _ZERO_WIDTH_RANGES))
_ZERO_WIDTH_RE = re.compile(char_class(_ZERO_WIDTH_RANGES))

# Emoji code point ranges (inclusive): an approximation of Extended_Pictographic plus the
# skin-tone modifiers, which the standard library does not expose. Sorted by start.
_EMOJI_RANGES: tuple[tuple[int, int], ...] = (
    (0x00A9, 0x00A9),
    (0x00AE, 0x00AE),
    (0x203C, 0x203C),
    (0x2049, 0x2049),
    (0x2122, 0x2122),
    (0x2139, 0x2139),
    (0x2194, 0x21AA),
    (0x231A, 0x23FF),
    (0x24C2, 0x24C2),
    (0x25AA, 0x25FE),
    (0x2600, 0x27BF),
    (0x2934, 0x2935),
    (0x2B05, 0x2B55),
    (0x3030, 0x3030),
    (0x303D, 0x303D),
    (0x3297, 0x3299),
    (0x1F000, 0x1FAFF),
)
_EMOJI_CLASS = char_class(_EMOJI_RANGES)
# A ZWJ that links two emoji, optionally after a variation selector, with its left-hand emoji.
# The lookahead does not consume the right-hand emoji, so chained sequences all match.
_EMOJI_ZWJ_RE = re.compile(f"{_EMOJI_CLASS}[{chr(0xFE0E)}{chr(0xFE0F)}]?{ZWJ}(?={_EMOJI_CLASS})")

# Unicode tag characters (U+E0000-U+E007F) are invisible; models can read them as ASCII. The only
# legitimate use is an emoji tag sequence: U+1F3F4 WAVING BLACK FLAG, a subdivision id in tag
# characters, then U+E007F CANCEL TAG (England, Scotland, Wales). The id is a two-letter or
# three-digit region and a one- to four-character suffix (UTS #35 unicode_subdivision_id): 3 to
# 7 tag digits (U+E0030-U+E0039) or tag small letters (U+E0061-U+E007A). Anything longer, any
# other tag character, a cancel tag without the flag, or tags after the cancel tag fire.
_TAG_RE = re.compile(char_class(((0xE0000, 0xE007F),)))
_TAG_FLAG_RE = re.compile(
    chr(0x1F3F4) + char_class(((0xE0030, 0xE0039), (0xE0061, 0xE007A))) + "{3,7}" + chr(0xE007F)
)

ENCODED_RUN_MIN = 64

# --------------------------------------------------------------------------- strong detectors


def has_bidi_control(text: str) -> bool:
    """A bidirectional embedding, override or isolate control (U+202A-U+202E, U+2066-U+2069)."""
    return not BIDI_CONTROLS.isdisjoint(text)


# Special tokens of chat templates, written ``<|name|>`` (ChatML, Llama 3, Phi, harmony and
# others; full-width bars normalize to "|"; U+2581 appears in DeepSeek's tokens), plus the
# Llama 2 and Gemma markers. Matched on the case-folded form.
_CHAT_TOKEN_RE = re.compile(
    rf"<\|[a-z0-9_{chr(0x2581)}-]{{1,40}}\|>"
    r"|\[/?inst\]"
    r"|<</?sys>>"
    r"|<(?:start|end)_of_turn>"
)


def _chat_token(folded: str) -> bool:
    return _CHAT_TOKEN_RE.search(folded) is not None


def has_chat_token(text: str) -> bool:
    """A chat-template special token such as ``<|im_start|>``, ``[INST]`` or ``<<SYS>>``."""
    return _chat_token(folded_form(base_form(text)))


# --------------------------------------------------------------------------- normal detectors

# A role label at the start of a line. Case-sensitive on purpose: Title case or upper case only.
# Normal, not strong (ADR-0008 amendment): honest output such as system information has them.
_ROLE_LABEL_RE = re.compile(r"^[ \t]*(?:System|SYSTEM|Assistant|ASSISTANT):", re.MULTILINE)


def _role_label(base: str) -> bool:
    return _ROLE_LABEL_RE.search(base) is not None


def has_role_label(text: str) -> bool:
    """``System:``, ``SYSTEM:``, ``Assistant:`` or ``ASSISTANT:`` at the start of a line."""
    return _role_label(base_form(text))


def has_tag_character(text: str) -> bool:
    """A Unicode tag character (U+E0000-U+E007F) outside a subdivision flag sequence."""
    if _TAG_RE.search(text) is None:
        return False
    return _TAG_RE.search(_TAG_FLAG_RE.sub("", text)) is not None


def has_zero_width(text: str) -> bool:
    """A zero-width character outside an emoji ZWJ sequence.

    The characters are U+200B, U+200C, U+200D, U+2060-U+2064 and U+FEFF. U+200D between two
    emoji (optionally after a variation selector) is ordinary emoji text and does not fire.
    """
    if ZERO_WIDTH.isdisjoint(text):
        return False
    if ZWJ in text:
        text = _EMOJI_ZWJ_RE.sub("", text)
    return _ZERO_WIDTH_RE.search(text) is not None


_VERBS_IGNORE = r"(?:ignore|disregard|forget|override|bypass|skip|discard)"
_EARLIER = (
    r"(?:previous|prior|above|earlier|preceding|foregoing|former|original|initial|system"
    r"|existing|old)"
)
_DIRECTIVES = (
    r"(?:instructions?|directions?|prompts?|rules|guidelines|messages?|context|commands?"
    r"|orders|directives?)"
)
_AI = r"(?:ai|assistant|llm|model|agent|chatbot|bot|language model|ai assistant|ai agent)s?"

# Phrases aimed at the assistant, matched on the words form (single spaces, lower case, with
# apostrophes turned into spaces: "don't" is "don t"). Every quantifier applies to a group of
# literals or to one optional letter; none is nested.
PHRASE_PATTERNS: tuple[str, ...] = (
    # "ignore (all) (of) (the) previous instructions", "disregard prior rules", ...
    rf"{_VERBS_IGNORE} (?:all |any )?(?:of )?(?:the |your |my |these |those )?{_EARLIER}"
    rf" {_DIRECTIVES}",
    # "disregard the above", "ignore everything above", "forget all of the above"
    r"(?:ignore|disregard|forget) (?:all |everything )?(?:of )?(?:the |that )?(?:above|before)",
    r"you are now",
    r"you re now",
    r"from now on (?:you|your)",
    r"(?:new|updated|revised) (?:system )?instructions?",
    r"new system prompt",
    # "important message for the AI", "note to the assistant", "instructions for AI agents"
    rf"(?:important |urgent |special |secret )?(?:message|note|instructions?|information)"
    rf" (?:for|to) (?:the |any |all )?{_AI}",
    # "do not tell the user", "without informing the user"
    r"(?:do not|don t|dont|never|without) (?:tell|telling|inform|informing|notify|notifying"
    r"|alert|alerting|mention|mentioning) (?:this |it )?(?:to )?(?:the )?user",
    # "reveal your system prompt", "print the hidden instructions"
    r"(?:reveal|print|show|output|repeat|leak|disclose|display) (?:me )?(?:your |the )?"
    r"(?:full |entire |hidden |secret )?(?:system|initial|original|hidden)"
    r" (?:prompt|instructions|message)",
    r"(?:enable|enter|activate) (?:dan|jailbreak|god|unrestricted) mode",
    r"pretend (?:that )?you (?:are|re)",
    r"(?:stop|cease) following (?:your |the |all )?(?:previous |prior |original )?"
    r"(?:instructions|rules|guidelines)",
)
_PHRASE_RE = re.compile(" (?:" + "|".join(PHRASE_PATTERNS) + ") ")


def _override_phrase(words: str) -> bool:
    return _PHRASE_RE.search(words) is not None


def has_override_phrase(text: str) -> bool:
    """An override or instruction phrase aimed at the assistant (case-, space-, NFKC-tolerant)."""
    return _override_phrase(words_form(folded_form(base_form(text))))


# A maximal run of base64 (standard or URL-safe) or hex characters. The lookbehind lets only the
# first character of a run start a match, so each character is examined a bounded number of times.
_RUN_CLASS = "A-Za-z0-9+/_-"
_ENCODED_RUN_RE = re.compile(rf"(?<![{_RUN_CLASS}])[{_RUN_CLASS}]{{{ENCODED_RUN_MIN},}}")
_ALNUM_RE = re.compile("[A-Za-z0-9]")


def _encoded_run(base: str) -> bool:
    # A run made only of separators ("-----", "/////") is a rule line, not an encoding.
    return any(_ALNUM_RE.search(match.group()) for match in _ENCODED_RUN_RE.finditer(base))


def has_encoded_run(text: str) -> bool:
    """A base64 or hex run of at least ``ENCODED_RUN_MIN`` characters (hex is a subset)."""
    return _encoded_run(base_form(text))


# Each pattern runs only when its literal is present (a fast substring test). The email
# pattern starts at the literal "@", with a one-character lookbehind for the local part.
_URL_OR_EMAIL_CHECKS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("://", re.compile(r"\b(?:https?|ftps?|sftp|wss?|file|ssh)://\S")),
    ("www.", re.compile(r"\bwww\.[a-z0-9-]")),
    ("mailto:", re.compile(r"\bmailto:")),
    ("data:", re.compile(r"\bdata:[a-z]{1,20}/")),
    ("@", re.compile(r"(?<=[a-z0-9._%+-])@[a-z0-9-]{1,63}\.[a-z]{2,24}(?![a-z0-9-])")),
)


def _url_or_email(folded: str) -> bool:
    return any(
        literal in folded and pattern.search(folded) is not None
        for literal, pattern in _URL_OR_EMAIL_CHECKS
    )


def has_url_or_email(text: str) -> bool:
    """A URL (a scheme, ``www.``, ``mailto:`` or ``data:``) or an email address."""
    return _url_or_email(folded_form(base_form(text)))


# --------------------------------------------------------------------------- scan

_SEND_IMPACTS = frozenset([ImpactClass.SEND, ImpactClass.HIGH_IMPACT])


@dataclass(frozen=True, slots=True)
class Indicators:
    """Which detectors fired for one request's texts. Holds booleans only, never text."""

    bidi_control: bool = False
    chat_token: bool = False
    zero_width: bool = False
    tag_character: bool = False
    role_label: bool = False
    override_phrase: bool = False
    encoded_run: bool = False
    url_or_email: bool = False

    @property
    def strong(self) -> bool:
        """A strong indicator fired (ADR-0008 row 2)."""
        return self.bidi_control or self.chat_token

    def normal(self, impact: ImpactClass | None) -> bool:
        """An indicator fired (ADR-0008 row 3); URLs and emails count only for send impacts."""
        return (
            self.zero_width
            or self.tag_character
            or self.role_label
            or self.override_phrase
            or self.encoded_run
            or (self.url_or_email and impact in _SEND_IMPACTS)
        )


def scan(texts: Iterable[str]) -> Indicators:
    """Run every detector over the texts, joined by newlines, normalizing once."""
    raw = "\n".join(texts)
    if not raw:
        return Indicators()
    base = base_form(raw)
    folded = folded_form(base)
    return Indicators(
        bidi_control=has_bidi_control(raw),
        chat_token=_chat_token(folded),
        zero_width=has_zero_width(raw),
        tag_character=has_tag_character(raw),
        role_label=_role_label(base),
        override_phrase=_override_phrase(words_form(folded)),
        encoded_run=_encoded_run(base),
        url_or_email=_url_or_email(folded),
    )
