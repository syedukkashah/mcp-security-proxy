"""``IntentSource`` over the local intent record (ADR-0013 §2-§4).

``assess`` returns ``ABSENT`` without a usable record: no session link, no record, an expired,
future-dated, unreadable, foreign or malformed record. With a usable record it returns
``UNMENTIONED`` when the call contains a destination that the counted digests do not cover (a
rejected destination-like token counts), or when the arguments exceed the extraction bounds (it
cannot be shown that every destination was named, and padding a call must not skip the check).
Otherwise it returns ``PRESENT``, including for a call with no destinations. ``PRESENT`` means
neither safe nor authorized. Assessment does not depend on the call's impact.

``IntentSettings`` selects what counts: ``scope`` picks the latest prompt's snapshot or the union
of the session's unexpired snapshots, and ``host_match = "subdomains"`` lets a recorded host
cover a call host's descendants at DNS label boundaries (the call host's ancestors with at least
two labels are compared; never the reverse, never a string suffix). Emails always compare whole.

Derived scope (ADR-0023 amendment 2026-12-16): ``observe_result`` adds the values a settled,
non-read call's result names, minus those its own arguments name (an echo of the agent's input
is not a new name), to an in-memory set that ``unnamed`` also honours. It is never
written to disk, holds at most ``MAX_DIGESTS`` digests and ends with the proxy session.

Expected record failures are ``ABSENT``; an unexpected exception propagates, so the pipeline
blocks as for any internal error. The session ID is passed in once (Claude Code:
``CLAUDE_CODE_SESSION_ID`` from the proxy's own environment, read at start by the caller).
``ctx.session_id`` is the proxy's session and is not used for matching.
"""

from __future__ import annotations

from collections.abc import Sequence

from mcp_security_proxy.core import (
    DecisionContext,
    IntentSettings,
    IntentState,
    SensitiveValue,
    ToolCall,
)
from mcp_security_proxy.intent.destinations import (
    MAX_TEXT_CHARS,
    Found,
    _strings,
    from_arguments,
)
from mcp_security_proxy.intent.hook import CLAUDE_CODE, MAX_SESSION_ID_CHARS
from mcp_security_proxy.intent.scope import scope_digest, scope_digests
from mcp_security_proxy.intent.store import MAX_DIGESTS, IntentStore

__all__ = ["LocalIntentSource"]


def _argument_digests(call: ToolCall) -> frozenset[str] | None:
    """The scope digests every string in ``call``'s arguments names, or ``None`` when they are
    beyond the bounds (too many nodes, too much text, too many values) and so not complete."""
    strings = _strings(call.arguments)
    if strings is None:
        return None
    digests: set[str] = set()
    for text in strings:
        if len(text) > MAX_TEXT_CHARS:
            return None
        found = scope_digests(text)
        if len(found) > MAX_DIGESTS:  # scope_digests stopped early
            return None
        digests |= found
    return frozenset(digests)


class LocalIntentSource:
    """Satisfies ``core.IntentSource``. Synchronous, local and bounded."""

    def __init__(
        self,
        settings: IntentSettings,
        session_id: str | None,
        *,
        client: str = CLAUDE_CODE,
        store: IntentStore | None = None,
    ) -> None:
        self._settings = settings
        self._session_id = session_id
        self._client = client
        self._store = IntentStore() if store is None else store
        self._derived: set[str] = set()

    def unnamed(
        self, values: Sequence[SensitiveValue], ctx: DecisionContext
    ) -> tuple[SensitiveValue, ...] | None:
        """The values none of whose forms the user's request named; ``None`` without scope."""
        session_id = self._session_id
        if not session_id or len(session_id) > MAX_SESSION_ID_CHARS:
            return None
        try:
            named = self._store.load_scope(
                self._client, session_id, self._settings.ttl_s, self._settings.scope
            )
            if named is None:
                return None
            derived = self._derived
            return tuple(
                value
                for value in values
                if not any(
                    (digest := scope_digest(value.kind, form)) in named or digest in derived
                    for form in value.forms
                )
            )
        except Exception:  # no usable record: the caller asks (ADR-0023 section 2)
            return None

    def observe_result(self, call: ToolCall, texts: Sequence[str], ctx: DecisionContext) -> None:
        """Add the values ``texts`` name, except those ``call``'s arguments name, to the derived
        scope, up to ``MAX_DIGESTS``."""
        try:
            echoed = _argument_digests(call)
            if echoed is None:  # arguments not readable whole: an echo could not be told apart
                return
            for text in texts:
                if len(self._derived) >= MAX_DIGESTS:
                    return
                for digest in scope_digests(text) - echoed:
                    if len(self._derived) >= MAX_DIGESTS:
                        return
                    self._derived.add(digest)
        except Exception:  # scope stays narrower; the caller asks
            return None

    def assess(self, call: ToolCall, ctx: DecisionContext) -> IntentState:
        session_id = self._session_id
        if not session_id or len(session_id) > MAX_SESSION_ID_CHARS:
            return IntentState.ABSENT
        named = self._store.load(
            self._client, session_id, self._settings.ttl_s, self._settings.scope
        )
        if named is None:
            return IntentState.ABSENT
        found = from_arguments(call.arguments)
        if found is None:  # too large or deep to scan fully: not shown to be named
            return IntentState.UNMENTIONED
        return IntentState.PRESENT if self._covered(found, named) else IntentState.UNMENTIONED

    def _covered(self, found: Found, named: frozenset[str]) -> bool:
        if found.rejected or not found.emails <= named:
            return False
        if self._settings.host_match == "subdomains":
            return all(any(digest in named for digest in chain) for chain in found.hosts)
        return all(chain[0] in named for chain in found.hosts)
