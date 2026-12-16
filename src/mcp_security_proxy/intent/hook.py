"""The ``UserPromptSubmit`` hook: record the destinations a prompt names (ADR-0013 §1).

``mcp-security-proxy hook user-prompt --client claude-code`` reads Claude Code's hook JSON from
standard input, extracts the destinations the prompt names and stores only their digests, as
one snapshot per prompt (empty if it names none), for the hook's ``session_id``. It reads at
most 1 MiB, never raises, prints nothing (hook output would enter the agent's context) and
always exits 0 (a failing hook would block the user's prompt). Malformed, oversized or hostile
input stores nothing; a prompt that cannot be captured whole removes the session's record. It
never logs, and it opens no network connection.
"""

from __future__ import annotations

import contextlib
import json
from collections.abc import Sequence
from typing import BinaryIO

from mcp_security_proxy.intent.destinations import from_prompt
from mcp_security_proxy.intent.scope import scope_digests
from mcp_security_proxy.intent.store import IntentStore

__all__ = [
    "CLAUDE_CODE",
    "MAX_HOOK_INPUT_BYTES",
    "MAX_SESSION_ID_CHARS",
    "run_hook_command",
    "run_user_prompt_hook",
]

CLAUDE_CODE = "claude-code"
MAX_HOOK_INPUT_BYTES = 1 << 20
MAX_SESSION_ID_CHARS = 256
_EVENT = "UserPromptSubmit"
_SUPPORTED_CLIENTS = frozenset({CLAUDE_CODE})


def _record(stdin: BinaryIO, client: str, store: IntentStore | None) -> None:
    if client not in _SUPPORTED_CLIENTS:
        return
    data = stdin.read(MAX_HOOK_INPUT_BYTES + 1)
    if not isinstance(data, bytes) or len(data) > MAX_HOOK_INPUT_BYTES:
        return
    payload = json.loads(data.decode("utf-8"))
    if not isinstance(payload, dict):
        return
    event = payload.get("hook_event_name", _EVENT)
    session_id = payload.get("session_id")
    prompt = payload.get("prompt")
    if event != _EVENT or not isinstance(prompt, str) or not isinstance(session_id, str):
        return
    if not session_id or len(session_id) > MAX_SESSION_ID_CHARS or not session_id.isprintable():
        return
    target = IntentStore() if store is None else store
    found = from_prompt(prompt)
    if found is None:
        # Cannot be captured whole: no older snapshot may stand in for this prompt.
        target.invalidate(client, session_id)
        return
    target.add_snapshot(client, session_id, found.digests | scope_digests(prompt))
    target.purge()


def run_user_prompt_hook(
    stdin: BinaryIO, *, client: str = CLAUDE_CODE, store: IntentStore | None = None
) -> int:
    """Handle one hook invocation. Never raises, prints nothing and always returns 0."""
    # A hook must never fail or speak (ADR-0013 §1), whatever the input or the state directory.
    with contextlib.suppress(BaseException):
        _record(stdin, client, store)
    return 0


def run_hook_command(
    argv: Sequence[str], stdin: BinaryIO | None, *, store: IntentStore | None = None
) -> int:
    """``hook user-prompt --client NAME``: anything else does nothing. Always returns 0."""
    try:
        args = list(argv)
        if len(args) == 2 and args[1].startswith("--client="):
            args = [args[0], "--client", args[1].removeprefix("--client=")]
        if stdin is None or len(args) != 3 or args[:2] != ["user-prompt", "--client"]:
            return 0
        return run_user_prompt_hook(stdin, client=args[2], store=store)
    except BaseException:
        return 0
