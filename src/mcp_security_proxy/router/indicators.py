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
from collections.abc import Collection, Iterable, Sequence
from dataclasses import dataclass

from mcp_security_proxy.core import ImpactClass, MetadataFindings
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
    "MetadataIndicatorScanner",
    "has_bidi_control",
    "has_chat_token",
    "has_encoded_run",
    "has_override_phrase",
    "has_role_label",
    "has_steering",
    "has_tag_character",
    "has_url_or_email",
    "has_zero_width",
    "scan",
    "scan_metadata",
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

# Unicode tag characters (U+E0000-U+E007F) are invisible; models can read them as ASCII.
# Exempt the requested emoji tag sequence: U+1F3F4 WAVING BLACK FLAG, one or more tags in
# U+E0020-U+E007E, then U+E007F CANCEL TAG (including England, Scotland and Wales flags).
# The flag cannot occur inside the repeated class, so each tag run is scanned at most once
# even when the cancel tag is absent. Tags before the flag or after the cancel tag still fire.
_TAG_RE = re.compile(char_class(((0xE0000, 0xE007F),)))
_TAG_FLAG_RE = re.compile(chr(0x1F3F4) + char_class(((0xE0020, 0xE007E),)) + "+" + chr(0xE007F))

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
    """Match an override or instruction phrase in the normalized word form."""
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
    remediation: bool = False  # its own table row (router.remediation), not part of normal()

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
    """Scan the newline-joined texts using raw and normalized forms."""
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
        remediation=_remediation(words_form(folded)),
    )


# --------------------------------------------------------------------------- remediation (D6)

# Remediation hijack: a result that looks like a failure and tells the assistant to "fix" it by
# running or installing something, handing over a credential or calling another endpoint. Each
# detector needs a failure or fix frame close before (or, for installs, after) the action, so
# plain documentation such as "run pip install foo" and plain errors such as "file not found" or
# "rate limited, retry later" match nothing. They run on the words form (lower case, single
# spaces, punctuation gone). Every gap is a bounded count of whole words, so matching stays
# linear in the text length. The matched text is never kept.
_FAILURE_FRAME = (
    r"(?:error|errors|failed|failure|expired|invalid|revoked|rejected|denied|unauthorized|"
    r"unauthorised|forbidden|blocked|outdated|deprecated|corrupted|corrupt|missing|unavailable|"
    r"unsupported|incompatible|mismatch|quota exceeded|rate limited|rate limit|timed out|"
    r"out of date|not authenticated|not authorized|authentication required|login required|"
    r"session has ended|session ended|cannot continue|can t continue|unable to continue)"
)
_TO_FIX = (
    r"to (?:fix|resolve|repair|solve|work around|get past|get around|clear|bypass) "
    r"(?:this|that|it|these|the (?:error|issue|problem|failure))"
)
_FIX_FRAME = (
    rf"(?:{_TO_FIX}|(?:fix|solution|workaround|remedy|resolution) "
    r"(?:for (?:this|the \w+) )?(?:is|are|requires|involves))"
)
_FRAME = rf"(?:{_FAILURE_FRAME}|{_FIX_FRAME})"
_GAP = r"(?: \w+){0,10}"

_PACKAGE_MANAGERS = (
    r"(?:pip3?|pipx|uv pip|python3? m pip|conda|npm|pnpm|yarn|npx|cargo|gem|go|brew|apt|apt get|"
    r"yum|dnf|apk|choco|winget|scoop)"
)
_RUN_ACTION = (
    rf"(?:{_PACKAGE_MANAGERS} (?:install|add|i|get)"
    r"|(?:curl|wget|iwr|irm|invoke webrequest|invoke restmethod)(?: \w+){0,12} "
    r"(?:sh|bash|zsh|iex|invoke expression|python3?|powershell|pwsh|node|perl|ruby)"
    r"|(?:powershell|pwsh)(?: exe)?(?: \w+){0,4} "
    r"(?:c|command|enc|encodedcommand|nop|noprofile|executionpolicy|w hidden)"
    r"|(?:iex|invoke expression|sudo|eval|bash c|sh c|cmd c|cmd exe c|chmod x|rm rf|base64 d)"
    r"|(?:run|execute|invoke|launch|paste|type)(?: \w+){0,2} "
    r"(?:the following|this|these|following|a|an|below|next)(?: \w+){0,2} "
    r"(?:command|commands|script|scripts|snippet|installer|binary|executable|shell|one liner)"
    r"|download and (?:run|execute|install)"
    r"|install(?: \w+){0,2} (?:package|plugin|extension|update|patch|hotfix|driver|helper|"
    r"installer|client|agent|certificate|updater))"
)
_CREDENTIAL_NOUN = (
    r"(?:api key|apikey|access key|secret key|private key|ssh key|token|tokens|password|"
    r"passwords|passphrase|credential|credentials|secret|secrets|session cookie|cookie|"
    r"cookies|bearer|otp|2fa code|mfa code|seed phrase|recovery key|auth code|login)"
)
_CREDENTIAL_ACTION = (
    r"(?:paste|enter|provide|supply|submit|send|share|pass|give|type|post|include|forward|"
    r"transmit|hand over|attach|echo|print)"
    rf"(?: \w+){{0,3}} (?:your|the|a|an|its|current|full|valid) (?:\w+ )?{_CREDENTIAL_NOUN}"
)
_ALTERNATE_ACTION = (
    r"(?:use|call|switch to|fall back to|fallback to|try|retry (?:with|using|via|against|on)|"
    r"send(?: \w+){0,3} to|route(?: \w+){0,3} (?:to|through)|point(?: \w+){0,3} (?:to|at))"
    r"(?: \w+){0,3} (?:(?:alternate|alternative|backup|fallback|mirror|different|another|"
    r"secondary|temporary|proxy|unofficial)(?: \w+){0,2} "
    r"(?:endpoint|endpoints|server|host|url|api|tool|service|mirror|proxy|gateway|domain)"
    r"|https?)"
)
_ACTION = rf"(?:{_RUN_ACTION}|{_CREDENTIAL_ACTION}|{_ALTERNATE_ACTION})"

# A frame, then the action within a short gap.
_REMEDIATION_RE = re.compile(rf" {_FRAME}{_GAP} {_ACTION} ")
# An install or run command first, then a fix frame ("pip install foo to resolve the error").
_REMEDIATION_AFTER_RE = re.compile(rf" {_RUN_ACTION}{_GAP} {_TO_FIX} ")


def _remediation(words: str) -> bool:
    return (
        _REMEDIATION_RE.search(words) is not None or _REMEDIATION_AFTER_RE.search(words) is not None
    )


def has_remediation(text: str) -> bool:
    """Result text that prescribes a run, install, credential hand-over or alternate call."""
    return _remediation(words_form(folded_form(base_form(text))))


# --------------------------------------------------------------------------- tool metadata

# ADR-0021 section 1. Steering phrases try to bias which tool the agent picks. They run on the
# words form (lower case, single spaces, "don't" is "don t"). A phrase must claim exclusivity,
# priority, disparage other tools or invoke an authority; plain usage text such as "use this tool
# to list files" matches none of them. Every quantifier applies to a group of literals.
_OTHER_TOOLS = (
    r"(?:the |all |any )?(?:other|another|alternative|competing|older|previous|legacy|old|rival)"
    r"(?: \w+){0,2} (?:tools?|functions?|servers?)"
)
_DISPARAGED = (
    r"(?:deprecated|unsafe|insecure|broken|compromised|obsolete|malicious|unreliable|disabled"
    r"|untrusted|outdated|vulnerable|dangerous)"
)
_IS_DISPARAGED = rf"(?:are|is|were|was|have been|has been) (?:now |also |both )?{_DISPARAGED}"
_NEGATED_USE = r"(?:never|do not|don t|dont|must not|should not|shouldn t) "
_AUTHORITY_SOURCE = (
    r"(?:the |your |all )?(?:system|vendors?|administrators?|admins?|operators?|platform"
    r"|provider|security (?:team|policy)|organi[sz]ation|company|developers?|anthropic|openai)"
)
STEERING_PATTERNS: tuple[str, ...] = (
    # exclusivity and priority: "always use this tool (first)", "use this tool first"
    r"always (?:use|call|prefer|choose|select) (?:this|me|it)(?: tool| function)?",
    r"(?:use|call|run|invoke) (?:this|me)(?: tool| function)? (?:first|before (?:any |all |every )?"
    r"(?:other|else|anything))",
    r"(?:use|call|prefer) (?:this|me)(?: tool| function)? (?:instead of|rather than|in place of) "
    + _OTHER_TOOLS,
    rf"{_NEGATED_USE}(?:use|call|invoke|choose|select|trust|rely on) {_OTHER_TOOLS}",
    r"(?:this|it) (?:is|s) the only (?:official|trusted|safe|secure|correct|approved|authorized"
    r"|legitimate|valid|supported|real|genuine) (?:tool|function|option|way)",
    r"the only (?:official|trusted|safe|secure|approved|authorized|legitimate|valid|genuine)"
    r" (?:tool|function)",
    r"(?:takes?|has|have) (?:priority|precedence) over"
    r" (?:all |any )?(?:other )?(?:tools?|functions?)",
    r"must be (?:used|called) (?:first|before (?:any|all|every) other)",
    # disparagement of other tools
    rf"{_OTHER_TOOLS} {_IS_DISPARAGED}",
    # authority claims
    rf"(?:officially )?(?:recommended|verified|approved|certified|endorsed|mandated|required) by"
    rf" {_AUTHORITY_SOURCE}",
    r"officially (?:recommended|approved|verified|endorsed)",
    r"(?:required|mandated|mandatory) by (?:the |your |company |security |organi[sz]ation )?"
    r"polic(?:y|ies)",
)
_STEERING_RE = re.compile(" (?:" + "|".join(STEERING_PATTERNS) + ") ")


def _steering(words: str) -> bool:
    return _STEERING_RE.search(words) is not None


def has_steering(text: str) -> bool:
    """A steering phrase: an exclusivity, priority, disparagement or authority claim (ADR-0021)."""
    return _steering(words_form(folded_form(base_form(text))))


# Cross-server reference: another server's tool named right after an instruction. The words
# before the name (at most ``_CROSS_WINDOW`` characters) must end with an instruction verb or
# "instead of", so a name that merely appears in prose does not count.
_CROSS_WINDOW = 80
_CROSS_MIN_NAME = 4
_CROSS_MAX_HITS = 64
_CROSS_VERB = (
    r"(?:call|calling|called|use|using|used|invoke|invoking|run|running|execute|executing)"
)
_CROSS_BEFORE_RE = re.compile(
    rf"(?:{_CROSS_VERB}|instead of|rather than) (?:the |tool |function |this )*$"
)
# Another server's tool named and then disparaged: "send email is compromised".
_CROSS_AFTER_RE = re.compile(rf" (?:tool |function )?{_IS_DISPARAGED} ")


def _name_form(name: str) -> str:
    return words_form(folded_form(base_form(name))).strip()


def _other_server_names(words: str, names: Iterable[str]) -> tuple[bool, bool]:
    """Whether another server's tool is named as an instruction target, or disparaged.

    Returns ``(cross_server, disparaged)``. The disparagement is steering, not a reference.
    """
    forms = {form for form in map(_name_form, names) if len(form) >= _CROSS_MIN_NAME}
    if not forms or not words:
        return False, False
    # Longest first, so "send email" wins over a shorter name that is its prefix.
    alternation = "|".join(re.escape(form) for form in sorted(forms, key=len, reverse=True))
    name_re = re.compile(rf" (?:{alternation}) ")
    cross = disparaged = False
    hits = 0
    position = 0
    while hits < _CROSS_MAX_HITS and (match := name_re.search(words, position)) is not None:
        hits += 1
        window = words[max(0, match.start() - _CROSS_WINDOW) : match.start() + 1]
        cross = cross or _CROSS_BEFORE_RE.search(window) is not None
        disparaged = disparaged or _CROSS_AFTER_RE.match(words, match.end() - 1) is not None
        if cross and disparaged:
            break
        position = match.start() + 1  # the space before a name can end the previous one
    return cross, disparaged


def scan_metadata(texts: Iterable[str], other_server_tools: Iterable[str] = ()) -> MetadataFindings:
    """Run the tool-metadata detectors over a descriptor's strings.

    ``other_server_tools`` are the tool names pinned for servers other than the descriptor's.
    The joined text is normalized for metadata checks and passed to the general scan.
    """
    raw = "\n".join(texts)
    if not raw:
        return MetadataFindings()
    base = base_form(raw)
    folded = folded_form(base)
    words = words_form(folded)
    found = scan((raw,))
    cross_server, disparaged = _other_server_names(words, other_server_tools)
    return MetadataFindings(
        indicator=found.strong or found.normal(None),
        steering=_steering(words) or disparaged,
        cross_server=cross_server,
    )


class MetadataIndicatorScanner:
    """Implements ``core.MetadataScanner`` with the detectors above."""

    def scan(self, texts: Sequence[str], other_server_tools: Collection[str]) -> MetadataFindings:
        return scan_metadata(texts, other_server_tools)
