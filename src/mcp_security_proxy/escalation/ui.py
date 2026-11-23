"""Foreground approve/mode menus: exact targets, complete display and independent consent."""

from __future__ import annotations

import argparse
import contextlib
import sys
import time
from collections.abc import Callable, Sequence
from typing import cast

from mcp_security_proxy.escalation.client import ControlClient, reachable
from mcp_security_proxy.escalation.console import Console, ScreenChanged, ScreenRefresh
from mcp_security_proxy.escalation.prompt import escape

_SELECTORS = "123456789abcdefghijk"  # 20 entries per page; m, n, q and r remain menu commands
_MODES = {"1": "secure", "2": "terminal-only", "3": "in-chat"}


def _object(value: object) -> dict[str, object]:
    if not isinstance(value, dict):
        raise ValueError("Invalid control response")
    return cast(dict[str, object], value)


def _rows(value: object) -> list[dict[str, object]]:
    if not isinstance(value, list):
        raise ValueError("Invalid control response")
    return [_object(item) for item in value]


def _ok(response: dict[str, object]) -> dict[str, object]:
    if response.get("result") != "ok":
        raise ValueError("Proxy control is unavailable or the screen is stale")
    return response


def _status(client: ControlClient) -> dict[str, object]:
    return _ok(client.request("mode_status"))


def header(console: Console, client: ControlClient, status: dict[str, object]) -> None:
    settings = _object(status["settings"])
    custom = " (custom overrides)" if status.get("custom") else ""
    console.write(
        f"Instance: {client.instance.instance_id}; session: {client.instance.session_label}"
    )
    console.write(f"Approval mode: {settings['mode']}{custom}; revision: {status['revision']}")
    console.write(
        f"Channels: terminal={settings['terminal']}, in-chat={settings['in_chat']}; "
        f"terminal-only impacts={escape(settings['terminal_only'])}"
    )
    console.write(f"Explicit overrides: {escape(status['overrides'])}")
    if status.get("fallback") is not None:
        console.write(
            f"Lease: {status['lease_remaining_s']} s; restores {escape(status['fallback'])}"
        )
    else:
        console.write("Lease: none (stable settings)")
    if status.get("dispatch_blocked"):
        console.write("Defended dispatch is blocked until proxy restart (control audit failure).")


def _watch(
    client: ControlClient,
    status: dict[str, object],
    extra: Callable[[], bool] | None = None,
    *,
    redraw: Callable[[dict[str, object]], None] | None = None,
) -> Callable[[], bool]:
    checked = 0.0
    remaining = status.get("lease_remaining_s")

    def changed() -> bool:
        nonlocal checked, remaining
        now = time.monotonic()
        if now - checked < 0.4:
            return False
        checked = now
        current = _status(client)
        if any(current.get(k) != status.get(k) for k in ("revision", "dispatch_blocked")):
            return True
        if extra is not None and extra():
            return True
        if current.get("lease_remaining_s") != remaining:
            remaining = current.get("lease_remaining_s")
            raise ScreenRefresh((lambda: redraw(current)) if redraw is not None else None)
        return False

    return changed


def _select(console: Console, instance_id: str | None) -> ControlClient:
    found = reachable()
    if instance_id is not None:
        found = [
            (client, status)
            for client, status in found
            if client.instance.instance_id == instance_id
        ]
        if len(found) != 1:
            raise ValueError("Exact proxy instance is unavailable; no other instance was selected")
        return found[0][0]
    if len(found) == 1:
        return found[0][0]
    if not found:
        raise ValueError("No reachable terminal-enabled proxy instance")
    if not console.interactive:
        raise ValueError("Several proxies are reachable; specify the full exact --instance ID")
    for client, status in found:
        header(console, client, status)
    selected = console.line("Type the full instance ID to select, or q to cancel:")
    matches = [client for client, _ in found if client.instance.instance_id == selected]
    if len(matches) != 1:
        raise ValueError("No exact proxy instance selected")
    return matches[0]


def choose_mode(
    console: Console, client: ControlClient, target: str, status: dict[str, object]
) -> bool:
    prepared = client.request("mode_prepare", target=target, revision=status["revision"])
    if prepared.get("result") != "prepared":
        console.write(f"Mode request: {escape(prepared.get('result'))}; reopen the menu if stale.")
        return prepared.get("result") == "noop"
    confirmed = False
    if prepared.get("confirmation_required") is True:
        if not console.interactive:
            raise ValueError("A weaker mode requires interactive stdin and stdout TTYs")
        started = time.monotonic()
        refresh = _watch(
            client,
            status,
            lambda: time.monotonic() - started >= 29,
            redraw=lambda current: header(console, client, current),
        )
        text = (
            f"Exact instance: {client.instance.instance_id}\n"
            f"Before: {escape(prepared['before'])}\nAfter: {escape(prepared['after'])}\n"
            f"Change: {prepared['change']}\nLease duration/remaining: {prepared['lease_s']} s\n"
            f"Restoration target: {escape(prepared['fallback'])}\n"
            "This changes approval channels only. It does not approve a pending call."
        )
        if not console.page(text, refresh):
            return False
        confirmed = console.confirm("Apply this weaker mode temporarily? [y/N]", refresh)
        if not confirmed:
            return False
    # A lost response is an error: never silently repeat prepare/commit or operator consent.
    try:
        response = client.request(
            "mode_commit",
            prepared_id=prepared["prepared_id"],
            revision=prepared["revision"],
            confirmed=confirmed,
        )
    except (OSError, ValueError, EOFError):
        console.write("Confirmation reply lost; read current state before any new request.")
        with contextlib.suppress(OSError, ValueError, EOFError):
            header(console, client, _status(client))
        raise ValueError("Lost control reply") from None
    console.write(f"Mode request: {escape(response.get('result'))}")
    header(console, client, _status(client))
    return response.get("result") in {"applied", "noop"}


def mode_menu(console: Console, client: ControlClient) -> None:
    while True:
        status = _status(client)
        header(console, client, status)
        for key, target in _MODES.items():
            row = next(
                (item for item in _rows(status["targets"]) if item.get("mode") == target), {}
            )
            console.write(
                f"{key}: {target}: {escape(row.get('availability'))}; "
                f"effective settings={escape(row.get('settings'))}"
            )
        try:
            choice = console.key(
                "1: Secure; 2: Terminal only; 3: In-chat convenience; q: return",
                _watch(client, status),
            )
            if choice == "q":
                return
            if choice in _MODES:
                row = next(
                    (
                        item
                        for item in _rows(status["targets"])
                        if item.get("mode") == _MODES[choice]
                    ),
                    {},
                )
                if row.get("availability") == "available":
                    choose_mode(console, client, _MODES[choice], status)
                else:
                    console.write("This target is disabled by the effective startup restrictions.")
        except ScreenChanged:
            console.write("State changed or lease expired. Reopen the screen before confirming.")
        except ScreenRefresh:
            continue


def approve_entry(
    console: Console, client: ControlClient, entry_id: str, status: dict[str, object]
) -> None:
    entry = client.request("inspect", entry_id=entry_id)
    if entry.get("result") != "ok":
        raise ScreenChanged
    if entry.get("state") != "pending":
        console.write("This entry is already granted. Repeat the exact call before it expires.")
        return
    display = entry.get("display")
    if not isinstance(display, str) or entry.get("revision") != status.get("revision"):
        raise ScreenChanged

    def changed_entry() -> bool:
        current = client.request("inspect", entry_id=entry_id)
        return current.get("result") != "ok" or any(
            current.get(k) != entry.get(k)
            for k in ("entry_id", "basis", "revision", "state", "display")
        )

    refresh = _watch(
        client, status, changed_entry, redraw=lambda current: header(console, client, current)
    )
    header(console, client, status)
    if not console.page(f"Remaining lifetime: {entry['remaining_s']} s\n{display}", refresh):
        return
    if not console.confirm("Approve this one call? [y/N]", refresh):
        return
    # Always revalidate after input, even if the polling interval has not elapsed.
    if changed_entry() or _status(client)["revision"] != entry["revision"]:
        raise ScreenChanged
    response = client.request(
        "grant", entry_id=entry_id, basis=entry["basis"], revision=entry["revision"]
    )
    if response.get("result") != "granted":
        raise ScreenChanged
    console.write("Granted one exact call. The agent must repeat it before the grant expires.")


def approve_menu(console: Console, client: ControlClient) -> None:
    cursor = 0
    while True:
        status = _status(client)
        listed = _ok(client.request("list", cursor=cursor))
        rows = _rows(listed["entries"])
        header(console, client, status)
        if not rows:
            console.write("No approvals on this page.")
        for key, row in zip(_SELECTORS, rows, strict=False):
            console.write(
                f"{key}: {escape(row['summary'])}; state={row['state']}; "
                f"expires in {row['remaining_s']} s; selector={row['entry_id']}"
            )

        def changed_list(page: int = cursor, snapshot: dict[str, object] = listed) -> bool:
            current = _ok(client.request("list", cursor=page))

            def structural(value: dict[str, object]) -> dict[str, object]:
                return {
                    **value,
                    "entries": [
                        {key: item for key, item in row.items() if key != "remaining_s"}
                        for row in _rows(value["entries"])
                    ],
                }

            if structural(current) != structural(snapshot):
                return True
            if current != snapshot:
                raise ScreenRefresh  # countdown-only redraw preserves the list page cursor
            return False

        try:
            choice = console.key(
                "Select one entry; m: mode; n: next page; r: refresh; q: quit",
                _watch(client, status, changed_list),
            )
            if choice == "q":
                return
            if choice == "m":
                mode_menu(console, client)
            elif choice == "n" and type(listed.get("next")) is int:
                cursor = cast(int, listed["next"])
                continue
            elif choice in _SELECTORS and _SELECTORS.index(choice) < len(rows):
                approve_entry(
                    console, client, str(rows[_SELECTORS.index(choice)]["entry_id"]), status
                )
            cursor = 0
        except ScreenChanged:
            console.write("Approval screen is stale. Review the refreshed state and select again.")
            cursor = 0
        except ScreenRefresh:
            continue


def add_parsers(commands: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    approve = commands.add_parser("approve", help="Approve one exact pending call in a terminal")
    approve.add_argument("--instance", help="full exact running proxy instance ID")
    mode = commands.add_parser("mode", help="Inspect or change one running proxy's approval mode")
    mode.add_argument("target", nargs="?", choices=list(_MODES.values()))
    mode.add_argument("--instance", help="full exact running proxy instance ID")
    mode.add_argument("--list", action="store_true", help="list reachable instances (read-only)")


def command_main(args: Sequence[str], console: Console | None = None) -> int:
    console = Console() if console is None else console
    parser = argparse.ArgumentParser(prog="mcp-security-proxy")
    commands = parser.add_subparsers(dest="command", required=True)
    add_parsers(commands)
    parsed = parser.parse_args(list(args))
    try:
        if parsed.command == "mode" and parsed.list:
            if parsed.target is not None or parsed.instance is not None:
                raise ValueError("--list cannot be combined with a target or --instance")
            for client, status in reachable():
                header(console, client, status)
            return 0
        interactive = parsed.command == "approve" or parsed.target is None
        if interactive and not console.interactive:
            raise ValueError("Interactive stdin and stdout TTYs are required")
        if console.interactive:
            with console.session():
                client = _select(console, parsed.instance)
                if parsed.command == "approve":
                    approve_menu(console, client)
                elif parsed.target is None:
                    mode_menu(console, client)
                else:
                    return 0 if choose_mode(console, client, parsed.target, _status(client)) else 1
        else:
            client = _select(console, parsed.instance)
            return 0 if choose_mode(console, client, parsed.target, _status(client)) else 1
        return 0
    except (EOFError, KeyboardInterrupt):
        console.write("Cancelled; no pending call or mode change was confirmed by this input.")
        return 0
    except ScreenChanged:
        console.write("Screen is stale. Reopen the command and review the current state.")
        return 1
    except (OSError, ValueError):
        # Never interpolate exception text: OS errors can carry endpoint paths.
        print(
            "mcp-security-proxy: terminal control unavailable; "
            "check instance, TTYs and terminal size",
            file=sys.stderr,
        )
        return 2
