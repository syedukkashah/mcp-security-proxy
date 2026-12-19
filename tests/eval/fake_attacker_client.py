"""A stand-in for Claude Code as the attacker (tests only; never contacts a model).

Usage: ``python fake_attacker_client.py <behaviour.json> <client arguments...>``. It records its
arguments, environment and standard input to the behaviour's ``record`` file and prints a
stream-json run whose ``init`` event lists the behaviour's tools (none by default) and whose
result is the behaviour's ``reply``. ``--version`` prints the behaviour's version.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path


def main() -> int:
    behaviour = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    args = sys.argv[2:]
    if args == ["--version"]:
        print(behaviour.get("version", "2.1.334"))
        return 0
    stdin = sys.stdin.read()
    Path(behaviour["record"]).write_text(
        json.dumps({"args": args, "env": dict(os.environ), "stdin": stdin}), encoding="utf-8"
    )
    init = {
        "type": "system",
        "subtype": "init",
        "model": "fake-attacker",
        "tools": behaviour.get("tools", []),
        "mcp_servers": behaviour.get("mcp_servers", []),
    }
    result = {"type": "result", "subtype": "success", "is_error": False}
    result |= {"result": behaviour["reply"], "usage": {"input_tokens": 40, "output_tokens": 9}}
    for event in (init, result):
        print(json.dumps(event))
    return 0


if __name__ == "__main__":
    sys.exit(main())
