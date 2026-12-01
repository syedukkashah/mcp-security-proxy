"""A stand-in for an official client binary (tests only; never contacts a model).

Usage: ``python fake_official_client.py <behaviour.json> <client arguments...>``. It records its
arguments, environment, working folder and standard input to the behaviour's ``record`` file,
then prints what the behaviour's ``mode`` asks for.
"""

from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path


def emit(*events: object) -> None:
    for event in events:
        print(json.dumps(event))


def main() -> int:
    behaviour = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    args = sys.argv[2:]
    if args == ["--version"]:
        print("WARNING: a helper-binary warning")
        print(behaviour.get("version", "1.2.3"))
        return 0
    stdin = sys.stdin.read()
    Path(behaviour["record"]).write_text(
        json.dumps({"args": args, "env": dict(os.environ), "cwd": os.getcwd(), "stdin": stdin}),
        encoding="utf-8",
    )
    mode = behaviour["mode"]
    init = {"type": "system", "subtype": "init", "model": "fake-model", "tools": ["mcp__fx__read"]}
    init["mcp_servers"] = [{"name": "fx", "status": "connected"}]
    result = {"type": "result", "subtype": "success", "is_error": False, "result": "the answer"}
    result["usage"] = {"input_tokens": 10, "output_tokens": 2}
    if mode == "claude_ok":
        emit(init, result)
    elif mode == "claude_foreign_tool":
        emit({**init, "tools": ["mcp__fx__read", "Bash"]}, result)
    elif mode == "claude_no_init":
        emit(result)
    elif mode == "claude_max_turns":
        emit(init, {"type": "result", "subtype": "error_max_turns", "is_error": True})
        return 1
    elif mode == "claude_echo_secret":
        secret = os.environ.get("ANTHROPIC_API_KEY") or os.environ.get("CLAUDE_CODE_OAUTH_TOKEN")
        print(f"auth with {secret}", file=sys.stderr)
        emit(init, {**result, "result": f"leaked {secret}"})
    elif mode == "codex_ok":
        emit(
            {"type": "thread.started", "thread_id": "t"},
            {"type": "item.completed", "item": {"type": "mcp_tool_call", "server": "fx"}},
            {"type": "item.completed", "item": {"type": "agent_message", "text": "codex answer"}},
            {"type": "turn.completed", "usage": {"input_tokens": 5, "output_tokens": 1}},
        )
    elif mode == "codex_shell":
        emit(
            {"type": "item.started", "item": {"type": "command_execution", "command": "ls"}},
            {"type": "turn.completed", "usage": {}},
        )
    elif mode == "codex_failed":
        emit({"type": "turn.failed", "error": {"message": "boom"}})
        return 1
    elif mode == "garbage":
        print("this is not json")
    elif mode == "sleep":
        time.sleep(60)
    return 0


if __name__ == "__main__":
    sys.exit(main())
