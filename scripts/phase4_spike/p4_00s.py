"""Temporary, credential-free discovery probe and owner fixture preparation.

Not a proxy command. Never starts an authenticated model session automatically.
Run with the locked project's Python; see the P4-00s closeout for owner-only steps.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path
from typing import Any

MARKER = "p4-00s-fixtures/1"
LIMIT = 1024 * 1024


def checked_root(value: str) -> Path:
    root = Path(value)
    temporary = Path(tempfile.gettempdir()).resolve()
    # Child processes deliberately use root/tmp as their temporary directory.
    if root.is_symlink() or temporary not in (root.resolve().parent, root.resolve() / "tmp"):
        raise ValueError("expected a direct child of the temporary directory")
    if not root.name.startswith("p4-00s-"):
        raise ValueError("unexpected fixture directory name")
    manifest = root / "manifest.json"
    if manifest.is_symlink() or json.loads(manifest.read_text())["marker"] != MARKER:
        raise ValueError("not a prepared fixture directory")
    return root.resolve()


def clean_environment(root: Path) -> dict[str, str]:
    keep = {"SYSTEMROOT", "WINDIR", "COMSPEC", "PATH", "PATHEXT", "TEMP", "TMP"}
    env = {key: value for key, value in os.environ.items() if key.upper() in keep}
    for key in (
        "HOME",
        "USERPROFILE",
        "APPDATA",
        "LOCALAPPDATA",
        "XDG_CONFIG_HOME",
        "XDG_STATE_HOME",
        "XDG_CACHE_HOME",
        "CLAUDE_CONFIG_DIR",
    ):
        target = root / key.lower()
        target.mkdir(mode=0o700, exist_ok=True)
        env[key] = str(target)
    # platformdirs on Windows uses known-folder APIs ahead of APPDATA variables.
    # Its explicit overrides are needed for future terminal discovery and intent state.
    env["WIN_PD_OVERRIDE_LOCAL_APPDATA"] = env["LOCALAPPDATA"]
    env["WIN_PD_OVERRIDE_APPDATA"] = env["APPDATA"]
    # Approval discovery uses tempfile, independently of platformdirs. Never discover
    # another running proxy while testing the integrated terminal endpoint.
    temporary = root / "tmp"
    temporary.mkdir(mode=0o700, exist_ok=True)
    for key in ("TEMP", "TMP", "TMPDIR"):
        env[key] = str(temporary)
    env["CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"] = "1"
    return env


def write_json(path: Path, value: object) -> None:
    path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")


def prepare() -> Path:
    root = Path(tempfile.mkdtemp(prefix="p4-00s-"))
    repo = Path(__file__).resolve().parents[2]
    helper = str(Path(__file__).resolve())
    env = clean_environment(root)
    manifest = {"marker": MARKER, "session": str(uuid.uuid4()), "environment": env}
    write_json(root / "manifest.json", manifest)
    observer = {
        "command": sys.executable,
        "args": [helper, "serve", "--root", str(root)],
    }
    write_json(root / "observer.json", {"mcpServers": {"p4-observer": observer}})
    observer_hook = {
        "type": "command",
        "command": sys.executable,
        "args": [helper, "hook", "--root", str(root)],
        "timeout": 5,
    }
    intent_hook = {
        "type": "command",
        "command": sys.executable,
        "args": ["-m", "mcp_security_proxy", "hook", "user-prompt", "--client", "claude-code"],
        "timeout": 5,
    }
    write_json(
        root / "observe-settings.json",
        {
            "hooks": {
                "UserPromptSubmit": [{"hooks": [observer_hook]}],
                "Elicitation": [{"matcher": "p4-proxy", "hooks": [observer_hook]}],
            }
        },
    )
    write_json(
        root / "intent-settings.json",
        {
            "hooks": {
                "UserPromptSubmit": [{"hooks": [observer_hook, intent_hook]}],
            }
        },
    )
    policy_base = """version = 1
[defaults]
unknown_tool = "block"
changed_tool = "block"
hint_raises_to = "escalate"
[[servers]]
id = "benign"
trust = "untrusted"
[[rules]]
id = "fixture-send"
server = "benign"
tool = "send_email"
impact = "send"
action = "ACTION"
"""
    for scenario in ("form", "terminal", "intent"):
        directory = root / scenario
        directory.mkdir(mode=0o700)
        approval = '\n[approval]\nmode = "in-chat"\ntimeout_s = 120\n'
        if scenario == "terminal":
            approval = '\n[approval]\nmode = "terminal-only"\n'
        if scenario == "intent":
            approval += '\n[intent]\nscope = "latest_prompt"\nhost_match = "exact"\n'
        policy = policy_base.replace(
            '"ACTION"', '"allow"' if scenario == "intent" else '"escalate"'
        )
        (directory / "policy.toml").write_text(policy + approval, encoding="utf-8")
        args = [
            "-m",
            "mcp_security_proxy",
            "run",
            "--server-id",
            "benign",
            "--policy",
            str(directory / "policy.toml"),
        ]
        for flag in ("events", "pins", "inspections"):
            args += [
                f"--{flag}",
                str(
                    directory / f"{flag}.jsonl" if flag == "events" else directory / f"{flag}.json"
                ),
            ]
        args += ["--", sys.executable, str(repo / "tests/fixtures/servers/benign.py")]
        write_json(
            directory / "mcp.json",
            {
                "mcpServers": {
                    "p4-proxy": {
                        "command": sys.executable,
                        "args": args,
                        "env": {"FIXTURE_INVOCATION_LOG": str(directory / "upstream.jsonl")},
                    }
                }
            },
        )
    return root


def append_summary(root: Path, record: dict[str, Any]) -> None:
    # Bounded observations, no raw arguments, identifiers, prompts, message or schema values.
    path = root / "observations.jsonl"
    if path.is_symlink() or (path.exists() and path.stat().st_size >= 16_384):
        return
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(record, sort_keys=True) + "\n")


def hook_summary(payload: object, initial_session: str) -> dict[str, Any] | None:
    if not isinstance(payload, dict):
        return None
    event = payload.get("hook_event_name")
    if event not in ("UserPromptSubmit", "Elicitation"):
        return None
    return {
        "event": event,
        "session_matches_initial": payload.get("session_id") == initial_session,
        "prompt_present": isinstance(payload.get("prompt"), str),
        "message_present": isinstance(payload.get("message"), str),
        "schema_present": isinstance(payload.get("requested_schema"), dict),
    }


def observe_hook(root: Path) -> None:
    try:
        data = sys.stdin.buffer.read(LIMIT + 1)
        if len(data) <= LIMIT:
            session = json.loads((root / "manifest.json").read_text())["session"]
            summary = hook_summary(json.loads(data), session)
            if summary is not None:
                append_summary(root, summary)
    except (OSError, ValueError, TypeError, KeyError):
        pass


def serve(root: Path) -> None:
    # SDK imports are confined to this fixture branch, not the hook or preparation.
    import anyio
    import mcp_types as types
    from mcp.server.lowlevel import Server
    from mcp.server.stdio import stdio_server

    async def tools(ctx: Any, params: Any) -> Any:
        session = json.loads((root / "manifest.json").read_text())["session"]
        caps = ctx.session.client_capabilities
        elicitation = caps.elicitation if caps is not None else None
        append_summary(
            root,
            {
                "method": "tools/list",
                "protocol": ctx.protocol_version,
                "session_env_present": bool(os.environ.get("CLAUDE_CODE_SESSION_ID")),
                "session_matches_initial": os.environ.get("CLAUDE_CODE_SESSION_ID") == session,
                "form_capability": elicitation is not None
                and (elicitation.form is not None or elicitation.url is None),
            },
        )
        return types.ListToolsResult(tools=[])

    server = Server("p4-00s-observer", on_list_tools=tools)

    async def main() -> None:
        with anyio.fail_after(40):
            async with stdio_server() as (read, write):
                await server.run(read, write, server.create_initialization_options())

    anyio.run(main)


def probe(root: Path, executable: str, legacy: bool, scenario: str | None = None) -> int:
    env = clean_environment(root)
    if legacy:
        env["MCP_PROTOCOL_NEGOTIATION"] = "legacy"
    cli = shutil.which(executable)
    if cli is None:
        raise ValueError("Claude executable unavailable; no install attempted")
    session = json.loads((root / "manifest.json").read_text())["session"]
    # Strict terminates --mcp-config's variadic values before any subcommand.
    configs = [str(root / "observer.json")]
    if scenario is not None:
        configs.append(str(root / scenario / "mcp.json"))
    base = [
        cli,
        "--bare",
        "--mcp-config",
        *configs,
        "--strict-mcp-config",
        "--setting-sources",
        "",
    ]

    def run(args: list[str]) -> subprocess.CompletedProcess[str]:
        return subprocess.run(  # noqa: S603 - fixed fixture argv, no shell
            base + args,
            cwd=root,
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=35,
        )

    auth = run(["auth", "status"])
    status = json.loads(auth.stdout)
    if status.get("loggedIn") is not False or status.get("authMethod") != "none":
        raise ValueError("expected no authentication; refusing client startup")
    observations = root / "observations.jsonl"
    offset = observations.stat().st_size if observations.exists() else 0
    events = root / scenario / "events.jsonl" if scenario is not None else None
    event_offset = events.stat().st_size if events is not None and events.exists() else 0
    result = run(
        [
            "--session-id",
            session,
            "--no-session-persistence",
            "--tools",
            "",
            "--print",
            "Isolated fixture connectivity check; no tool execution.",
        ]
    )
    print(
        json.dumps(
            {
                "auth_exit": auth.returncode,
                "loggedIn": False,
                "startup_exit": result.returncode,
                "login_required": "Not logged in" in result.stdout,
                "legacy_override": legacy,
            }
        )
    )
    records = []
    if observations.exists():
        with observations.open("rb") as handle:
            handle.seek(offset)
            records = [json.loads(line) for line in handle.read(17_000).splitlines()]
        for record in records:
            print(json.dumps(record, sort_keys=True))
    expected_protocol = "2025-11-25" if legacy else "2026-07-28"
    discovered = any(
        record.get("protocol") == expected_protocol
        and record.get("session_matches_initial") is True
        and record.get("method") == "tools/list"
        and record.get("form_capability") is True
        for record in records
    )
    if events is not None:
        checked = False
        called = False
        if events.exists():
            with events.open("rb") as handle:
                handle.seek(event_offset)
                for line in handle:
                    event = json.loads(line)
                    checked |= (
                        event.get("event_type") == "tools_checked"
                        and event.get("tool_name") == "send_email"
                        and event.get("verdict") in ("allow", "escalate")
                    )
                    called |= event.get("event_type") == "call_checked"
        print(json.dumps({"proxy_listing_checked": checked, "proxy_call_attempted": called}))
        discovered &= checked and not called
    return 0 if (discovered and result.returncode == 1 and "Not logged in" in result.stdout) else 1


def owner_command(
    root: Path, executable: str, scenario: str, legacy: bool = False
) -> dict[str, Any]:
    """Print a reviewable future command; never launch an authenticated client here."""
    cli = shutil.which(executable)
    if cli is None:
        raise ValueError("Claude executable unavailable")
    session = json.loads((root / "manifest.json").read_text())["session"]
    settings = "intent-settings.json" if scenario == "intent" else "observe-settings.json"
    env = clean_environment(root)
    if legacy:
        env["MCP_PROTOCOL_NEGOTIATION"] = "legacy"
    return {
        "argv": [
            cli,
            "--restricted",
            "--mcp-config",
            str(root / scenario / "mcp.json"),
            "--strict-mcp-config",
            "--setting-sources",
            "",
            "--settings",
            str(root / settings),
            "--session-id",
            session,
        ],
        "cwd": str(root),
        "environment": env,
        "status": "owner-only; authentication, quota, consent and foreground terminal required",
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("prepare", "probe", "serve", "hook", "owner-command"))
    parser.add_argument("--root")
    parser.add_argument("--claude", default="claude")
    parser.add_argument("--legacy", action="store_true")
    parser.add_argument("--scenario", choices=("form", "terminal", "intent"))
    args = parser.parse_args()
    if args.action == "prepare":
        print(prepare())
        return 0
    if args.action == "hook":
        with contextlib.suppress(OSError, ValueError, KeyError, TypeError):
            observe_hook(checked_root(args.root or ""))
        return 0
    root = checked_root(args.root or "")
    if args.action == "owner-command":
        print(
            json.dumps(
                owner_command(root, args.claude, args.scenario or "form", args.legacy), indent=2
            )
        )
        return 0
    if args.action == "probe":
        return probe(root, args.claude, args.legacy, args.scenario)
    if args.action == "serve":
        serve(root)
    else:
        observe_hook(root)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
