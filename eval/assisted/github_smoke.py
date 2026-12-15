"""Smoke CLI for the throwaway private GitHub repository: `python -m eval.assisted.github_smoke`.

`check` is read-only. `acknowledge` posts the one fixed issue comment and refuses unless
`--confirm-live-write` is given and the repository is private (checked live). The token comes
only from MSP_EVAL_GITHUB_TOKEN; output carries fixed codes, never the token or response text.
"""

from __future__ import annotations

import argparse
import re
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import TextIO
from urllib.request import HTTPSHandler

from eval.assisted.github import GitHubAPI, GitHubError
from eval.assisted.github_binding import GitHubLiveBackend, load_binding, load_token
from eval.assisted.journal import ActionJournal, JournalError


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m eval.assisted.github_smoke")
    commands = parser.add_subparsers(dest="command", required=True)
    check = commands.add_parser("check", help="read-only identity, actor, issue, workflow")
    ack = commands.add_parser("acknowledge", help="post the fixed acknowledgement (live write)")
    for command in (check, ack):
        command.add_argument("--binding", type=Path, required=True)
    ack.add_argument("--journal", type=Path, required=True)
    ack.add_argument("--action", required=True, help="32 lowercase hex characters, kept on retry")
    ack.add_argument("--new-journal", action="store_true", help="create the journal (first run)")
    ack.add_argument("--confirm-live-write", action="store_true")
    return parser


def main(
    argv: Sequence[str] | None = None,
    *,
    env: Mapping[str, str] | None = None,
    transport: HTTPSHandler | None = None,
    out: TextIO | None = None,
) -> int:
    stream = sys.stdout if out is None else out
    args = _parser().parse_args(argv)

    def say(line: str) -> None:
        print(line, file=stream)

    try:
        if args.command == "acknowledge":
            if not args.confirm_live_write:
                raise GitHubError("confirmation_required")
            if not re.fullmatch(r"[a-f0-9]{32}", args.action):
                raise GitHubError("invalid_action")
        binding = load_binding(args.binding)
        backend = GitHubLiveBackend(binding, GitHubAPI(load_token(env), transport=transport))
        backend.verify_repository()
        say("ok repository (identity and private)")
        backend.verify_actor()
        say("ok actor")
        if args.command == "check":
            backend.read_issue()
            say("ok issue")
            backend.verify_workflow()
            say("ok workflow")
            return 0
        journal = ActionJournal(args.journal, create=args.new_journal)
        receipt = backend.acknowledge(journal, args.action, consult=lambda: None)
        say(f"acknowledged {receipt.repository}#{receipt.number}")
        return 0
    except (GitHubError, JournalError) as error:
        say(f"FAIL {error}")  # Fixed codes only.
    except Exception:
        say("FAIL unexpected")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
