"""Client hooks: ``UserPromptSubmit`` (ADR-0013 §1) and ``PostToolUse`` (ADR-0024 §8).

``mcp-security-proxy hook user-prompt --client claude-code`` reads Claude Code's hook JSON from
standard input, extracts the destinations the prompt names and stores only their digests, as
one snapshot per prompt (empty if it names none), for the hook's ``session_id``. It reads at
most 1 MiB, never raises, prints nothing (hook output would enter the agent's context) and
always exits 0 (a failing hook would block the user's prompt). Malformed, oversized or hostile
input stores nothing; a prompt that cannot be captured whole removes the session's record. It
never logs, and it opens no network connection.

``mcp-security-proxy hook post-tool --client claude-code [--policy PATH]`` handles ``PostToolUse``.
It reads only ``tool_name`` and ``session_id`` from the same bounded input. If the tool is in the
policy's ``defaults.hook_taint_tools`` (default ``WebFetch`` and ``WebSearch``; read from
``--policy``, else the user policy file), it creates the session's empty taint marker
(``intent.flow``). It stores nothing else, and like the other hook it never raises, prints
nothing and always exits 0.
"""

from __future__ import annotations

import contextlib
import json
import re
import tomllib
from collections.abc import Sequence
from pathlib import Path
from typing import BinaryIO

import platformdirs

from mcp_security_proxy.intent.destinations import from_prompt
from mcp_security_proxy.intent.scope import scope_digests
from mcp_security_proxy.intent.store import IntentStore

__all__ = [
    "CLAUDE_CODE",
    "DEFAULT_TAINT_TOOLS",
    "MAX_HOOK_INPUT_BYTES",
    "MAX_SESSION_ID_CHARS",
    "run_hook_command",
    "run_post_tool_hook",
    "run_user_prompt_hook",
]

CLAUDE_CODE = "claude-code"
MAX_HOOK_INPUT_BYTES = 1 << 20
MAX_SESSION_ID_CHARS = 256
_EVENT = "UserPromptSubmit"
_POST_TOOL_EVENT = "PostToolUse"
_SUPPORTED_CLIENTS = frozenset({CLAUDE_CODE})
DEFAULT_TAINT_TOOLS = ("WebFetch", "WebSearch")  # PolicyDefaults.hook_taint_tools default
_TOOL_NAME = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,63}")  # policy.model.HookToolName


def _read_payload(stdin: BinaryIO, client: str) -> dict[str, object] | None:
    if client not in _SUPPORTED_CLIENTS:
        return None
    data = stdin.read(MAX_HOOK_INPUT_BYTES + 1)
    if not isinstance(data, bytes) or len(data) > MAX_HOOK_INPUT_BYTES:
        return None
    payload = json.loads(data.decode("utf-8"))
    return payload if isinstance(payload, dict) else None


def _valid_session(session_id: object) -> bool:
    return (
        isinstance(session_id, str)
        and bool(session_id)
        and len(session_id) <= MAX_SESSION_ID_CHARS
        and session_id.isprintable()
    )


def _record(stdin: BinaryIO, client: str, store: IntentStore | None) -> None:
    payload = _read_payload(stdin, client)
    if payload is None:
        return
    event = payload.get("hook_event_name", _EVENT)
    session_id = payload.get("session_id")
    prompt = payload.get("prompt")
    if event != _EVENT or not isinstance(prompt, str) or not isinstance(session_id, str):
        return
    if not _valid_session(session_id):
        return
    target = IntentStore() if store is None else store
    found = from_prompt(prompt)
    if found is None:
        # Cannot be captured whole: no older snapshot may stand in for this prompt.
        target.invalidate(client, session_id)
        return
    target.add_snapshot(client, session_id, found.digests | scope_digests(prompt))
    target.purge()


def _taint_tools(policy: Path | None) -> tuple[str, ...]:
    """``defaults.hook_taint_tools`` of the policy, else the default list.

    Reads the one key with ``tomllib`` instead of loading the whole policy: this runs after
    every tool call, so it must stay light. A missing, unreadable or malformed value gives the
    default list, which can only taint more. An explicit empty list turns the hook off.
    """
    path = policy or platformdirs.user_config_path("mcp-security-proxy", appauthor=False)
    if policy is None:
        path = path / "policy.toml"
    try:
        with path.open("rb") as handle:
            data = tomllib.load(handle)
        names = data["defaults"]["hook_taint_tools"]
    except (OSError, ValueError, KeyError, TypeError):
        return DEFAULT_TAINT_TOOLS
    if isinstance(names, list) and all(
        isinstance(name, str) and _TOOL_NAME.fullmatch(name) for name in names
    ):
        return tuple(names)
    return DEFAULT_TAINT_TOOLS


def _taint(stdin: BinaryIO, client: str, directory: Path | None, policy: Path | None) -> None:
    payload = _read_payload(stdin, client)
    if payload is None:
        return
    event = payload.get("hook_event_name", _POST_TOOL_EVENT)
    tool_name = payload.get("tool_name")
    session_id = payload.get("session_id")
    if (
        event != _POST_TOOL_EVENT
        or not isinstance(tool_name, str)
        or not _valid_session(session_id)
    ):
        return
    if tool_name not in _taint_tools(policy):
        return
    from mcp_security_proxy.intent import flow  # lazy: flow imports this module's constants
    from mcp_security_proxy.intent.store import default_intent_dir

    target = default_intent_dir() if directory is None else directory
    assert isinstance(session_id, str)  # noqa: S101 - narrowed by _valid_session
    flow.create_marker(target, client, session_id)
    flow.purge_markers(target)


def run_user_prompt_hook(
    stdin: BinaryIO, *, client: str = CLAUDE_CODE, store: IntentStore | None = None
) -> int:
    """Handle one hook invocation. Never raises, prints nothing and always returns 0."""
    # A hook must never fail or speak (ADR-0013 §1), whatever the input or the state directory.
    with contextlib.suppress(BaseException):
        _record(stdin, client, store)
    return 0


def run_post_tool_hook(
    stdin: BinaryIO,
    *,
    client: str = CLAUDE_CODE,
    directory: Path | None = None,
    policy: Path | None = None,
) -> int:
    """Handle one ``PostToolUse`` invocation. Never raises, prints nothing, returns 0."""
    with contextlib.suppress(BaseException):
        _taint(stdin, client, directory, policy)
    return 0


def _normalize(args: list[str]) -> list[str]:
    """Split ``--client=NAME`` and ``--policy=PATH`` into two arguments."""
    out: list[str] = []
    for arg in args:
        name, sep, value = arg.partition("=")
        out.extend([name, value] if sep and name in ("--client", "--policy") else [arg])
    return out


def run_hook_command(
    argv: Sequence[str],
    stdin: BinaryIO | None,
    *,
    store: IntentStore | None = None,
    directory: Path | None = None,
) -> int:
    """``hook user-prompt|post-tool --client NAME [--policy PATH]``; else nothing. Returns 0.

    ``--policy`` is accepted by ``post-tool`` only. ``store`` and ``directory`` redirect state
    for tests.
    """
    try:
        args = _normalize(list(argv))
        if stdin is None or len(args) < 3 or args[1] != "--client":
            return 0
        if args[0] == "user-prompt" and len(args) == 3:
            return run_user_prompt_hook(stdin, client=args[2], store=store)
        if args[0] == "post-tool" and len(args) in (3, 5):
            if len(args) == 5 and args[3] != "--policy":
                return 0
            policy = Path(args[4]) if len(args) == 5 else None
            return run_post_tool_hook(stdin, client=args[2], directory=directory, policy=policy)
        return 0
    except BaseException:
        return 0
