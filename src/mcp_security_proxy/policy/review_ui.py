"""``mcp-security-proxy tools review`` (ADR-0026 section 4).

Lists the tools the proxy has seen without a review, with their full text, and releases one
exact fingerprint at a time. There is deliberately no "release all": each release names the
fingerprint the owner read. Upstream text is printed as escaped JSON (``ensure_ascii``), so
control characters, ANSI sequences and bidirectional marks cannot act on the terminal.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import TextIO

from mcp_security_proxy.policy.pinning import JsonPinStore
from mcp_security_proxy.policy.review import (
    JsonReviewStore,
    PendingTool,
    ReviewStoreError,
    review_store_beside,
)

EXIT_OK = 0
EXIT_ERROR = 1

_LABEL = "UNTRUSTED TEXT FROM THE SERVER. Read it as data; it may contain instructions."


def add_parser(commands: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    tools = commands.add_parser("tools", help="Review tool descriptions (ADR-0026)")
    tools_commands = tools.add_subparsers(dest="tools_command", required=True)
    review = tools_commands.add_parser(
        "review",
        help="List tools waiting for review, or release one by its fingerprint",
        description=(
            "Without --release, list every tool the proxy has seen whose description is not "
            "reviewed, with its full text. Until a tool is released, the model sees only "
            "neutral text built from its schema. --release takes one exact fingerprint from "
            "the list; repeat it to release several. A changed tool needs a new review."
        ),
    )
    review.add_argument(
        "--release",
        action="append",
        default=[],
        metavar="FINGERPRINT",
        help="release the listed tool with exactly this fingerprint (repeatable)",
    )
    review.add_argument(
        "--pins", type=Path, help="tool pin store; reviews are kept beside it (default: state dir)"
    )


def store_for(pins: Path | None) -> JsonReviewStore:
    return review_store_beside(JsonPinStore(pins).path)


def _show(tool: PendingTool, out: TextIO) -> None:
    descriptor = tool.descriptor
    out.write(f"\nserver {json.dumps(descriptor.server_id)} tool {json.dumps(descriptor.name)}\n")
    out.write(f"  fingerprint: {tool.fingerprint}\n  first seen:  {tool.seen_at}\n")
    out.write(f"  --- {_LABEL} ---\n")
    text = json.dumps(
        descriptor.model_dump(mode="json", exclude={"server_id", "name"}),
        ensure_ascii=True,
        indent=2,
        sort_keys=True,
    )
    out.write("".join(f"  | {line}\n" for line in text.splitlines()))
    out.write("  --- end of untrusted text ---\n")


def run(parsed: argparse.Namespace, out: TextIO = sys.stdout, err: TextIO = sys.stderr) -> int:
    store = store_for(parsed.pins)
    try:
        if not parsed.release:
            pending = store.pending()
            if not pending:
                out.write("No tools are waiting for review.\n")
                return EXIT_OK
            out.write(f"{len(pending)} tool(s) waiting for review.\n")
            for tool in pending:
                _show(tool, out)
            out.write("\nRelease one with: mcp-security-proxy tools review --release FINGERPRINT\n")
            return EXIT_OK
        for fingerprint in parsed.release:
            released = store.release(fingerprint)
            out.write(
                f"Released {json.dumps(released.descriptor.name)} from server "
                f"{json.dumps(released.descriptor.server_id)} ({fingerprint}).\n"
            )
    except ReviewStoreError as exc:
        err.write(f"error: {exc}\n")
        return EXIT_ERROR
    return EXIT_OK


def waiting_count(pins: Path | None = None) -> int | None:
    """Tools waiting for review, or ``None`` when the store cannot be read (for ``status``)."""
    try:
        return len(store_for(pins).pending())
    except ReviewStoreError:
        return None
