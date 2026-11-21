"""Prepare isolated client checks or drive a bounded native terminal-approval smoke check.

Run with the repository's development environment. No installed client is launched here.
Only disposable synthetic files are created; human observations remain explicitly unrecorded.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import shlex
import subprocess
import sys
import tempfile
import time
from pathlib import Path

# Reuse the real-process test harness, including its directory-only bootstrap.
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tests/integration/transport"))
from phase4_support import SEND, Phase4Process, call, inspect_one
from transport_support import ERAS, ProxyFiles, fixture_env, invocations

MARKER = "disposable-phase4-manual-v1"
SCRIPT = Path(__file__).resolve()


def shell_command(args: list[str], *, powershell: bool) -> str:
    if powershell:
        return "& " + " ".join("'" + arg.replace("'", "''") + "'" for arg in args)
    return shlex.join(args)


def quoted(value: Path, *, powershell: bool) -> str:
    return "'" + str(value).replace("'", "''" if powershell else "'\"'\"'") + "'"


def load(root: Path) -> Phase4Process:
    root = root.resolve(strict=True)
    # A control invocation can only use one of this helper's disposable temp directories.
    if (
        root.parent != Path(tempfile.gettempdir()).resolve()
        or not root.name.startswith("p4-manual-")
        or (root / "fixture-marker").read_text(encoding="ascii") != MARKER
    ):
        raise ValueError("Expected a disposable directory created by this helper")
    env = fixture_env(root / "proxy/invocations.jsonl")
    env.update(P4_FIXTURE_TEMP=str(root / "runtime"), P4_FIXTURE_STATE=str(root / "proxy/state"))
    return Phase4Process(ProxyFiles(root / "proxy"), env)


def create() -> tuple[Path, Phase4Process]:
    root = Path(tempfile.mkdtemp(prefix="p4-manual-"))
    (root / "fixture-marker").write_text(MARKER, encoding="ascii")
    h = Phase4Process.prepare(
        root / "proxy", root / "runtime", approval='mode = "in-chat"\nmax_prompts = 8', intent=""
    )
    return root, h


def instructions(root: Path, h: Phase4Process) -> None:
    config = root / "mcp.json"
    config.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "p4-fixture": {
                        "command": sys.executable,
                        "args": h.command()[1:],
                        "env": {key: h.env[key] for key in ("P4_FIXTURE_TEMP", "P4_FIXTURE_STATE")},
                    }
                }
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    settings = root / "client/.claude/settings.json"
    settings.parent.mkdir(parents=True)
    hook = (
        shell_command([sys.executable, str(SCRIPT), "--hook", str(root)], powershell=False)
        if sys.platform != "win32"
        else subprocess.list2cmdline([sys.executable, str(SCRIPT), "--hook", str(root)])
    )
    settings.write_text(
        json.dumps(
            {
                "hooks": {
                    "UserPromptSubmit": [
                        {
                            "hooks": [
                                {
                                    "type": "command",
                                    "command": hook,
                                    "timeout": 10,
                                }
                            ]
                        }
                    ]
                }
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    (root / "claude-config").mkdir()
    launch = ["claude", "--strict-mcp-config", "--mcp-config", str(config)]
    print(f"Disposable synthetic fixture: {root}")
    print("No client was launched. Human UI observations: UNRECORDED.")
    print("Stop after 10 minutes or eight new questions; close this throwaway client afterwards.")
    for powershell in (True, False):
        print("\nPowerShell (new disposable terminal):" if powershell else "\nPOSIX shell:")
        print(
            ("Set-Location " if powershell else "cd ")
            + quoted(root / "client", powershell=powershell)
        )
        if powershell:
            print("$env:CLAUDE_CONFIG_DIR = " + quoted(root / "claude-config", powershell=True))
            print(shell_command(launch, powershell=True))
        else:
            print(
                "CLAUDE_CONFIG_DIR="
                + quoted(root / "claude-config", powershell=False)
                + " "
                + shlex.join(launch)
            )
    print("\nOperator checks (record actual observations and versions separately):")
    print("1. Use only p4-fixture tools; all upstream effects are simulated.")
    print("2. Request write_file(path=synthetic.txt, content=synthetic); verify complete form,")
    print("   enter its actual code once, then request a different content with a wrong code.")
    print("3. Request another different write, close/cancel its form, and verify it stays blocked.")
    print("4. In a second terminal run the command below, select the exact synthetic instance,")
    print("   press m then 2 (Terminal only), request a new write, page to the end and approve.")
    print("   Enter/EOF must not grant; m during paging/confirmation must not switch modes.")
    print(
        "   Retry that exact call once (it may run once). A further identical replay must require"
        " new consent."
    )
    print(
        "   Inspect only invocations.jsonl under the printed fixture to verify actual executions."
    )
    print("5. Restart this throwaway client to restore startup mode; mention a named synthetic")
    print("   destination in the prompt, then request send_email to unnamed@example.test:")
    print("   the unmatched recipient should add the intent reason; policy approval still applies.")
    print("   In a new prompt with no destination, repeat the tool request; the old mention must")
    print("   not carry over.")
    print("6. Record narrow-window paging, literal escaped controls, pending-list refresh and")
    print("   mode headers/default-no behavior. Do not call this a second-account isolation proof.")
    for powershell in (True, False):
        print(
            shell_command(
                [sys.executable, str(SCRIPT), "--control", str(root)], powershell=powershell
            )
        )
    print("No auth/config is copied from your real profile. If the isolated client needs sign-in,")
    print("stop and record that gate; this helper does not access credentials or create accounts.")
    print("After all processes exit, remove only the printed directory with your file manager.")
    print("CI matrix, real-client UI and deferred second-account denial remain separate gates.")


async def terminal(root: Path, h: Phase4Process, era: str) -> int:
    # This driver deliberately has no form capability, so the real terminal channel is required.
    async with h.session(era) as session:
        await session.list_tools()
        pending = await call(session, "send_email", SEND)
        if not pending.is_error or invocations(h.files.log):
            raise RuntimeError("Synthetic call ran before approval")
        client = h.control()
        entry = inspect_one(client)
        print(
            "Human UI observations: UNRECORDED. Driver will wait at most 180 seconds.", flush=True
        )
        print("In a second native terminal run:", flush=True)
        args = [
            sys.executable,
            str(SCRIPT),
            "--control",
            str(root),
            "--instance",
            client.instance.instance_id,
        ]
        print(shell_command(args, powershell=sys.platform == "win32"), flush=True)
        print(
            "Select the pending send, page fully, verify synthetic arguments, then confirm once.",
            flush=True,
        )
        deadline = time.monotonic() + 180
        while time.monotonic() < deadline:
            state = client.request("inspect", entry_id=entry["entry_id"])
            if state.get("state") == "granted":
                result = await call(session, "send_email", SEND)
                replay = await call(session, "send_email", SEND)
                if result.is_error or not replay.is_error or len(invocations(h.files.log)) != 1:
                    raise RuntimeError("Synthetic single-use execution check failed")
                print(
                    "Automated fixture observation: one upstream call; unapproved repeat blocked."
                )
                print("Record the human UI observation separately; it was not certified.")
                return 0
            if state.get("result") != "ok":
                print("Pending subject expired or was revoked; no human UI result recorded.")
                return 2
            await asyncio.sleep(0.2)
        print("Timed out; human UI result remains unrecorded.")
        return 2


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_mutually_exclusive_group(required=True)
    actions.add_argument("--prepare", action="store_true", help="print isolated real-client steps")
    actions.add_argument("--terminal", action="store_true", help="drive a native terminal check")
    actions.add_argument("--control", type=Path, help="open approve for this helper's fixture")
    actions.add_argument("--hook", type=Path, help="silent hook for a prepared throwaway client")
    parser.add_argument("--instance", help="exact instance ID printed by the terminal driver")
    parser.add_argument("--era", choices=ERAS, default="modern")
    options = parser.parse_args()
    if options.hook:
        # Hook stdin is bounded by the production hook; never capture its prompt in a file.
        h = load(options.hook)
        return subprocess.run(  # noqa: S603 - fixed local hook; stdin is never logged
            h.entry("hook", "user-prompt", "--client", "claude-code"),
            env=h.env,
            check=False,
        ).returncode
    if options.control:
        h = load(options.control)
        args = ["approve"]
        if options.instance:
            args += ["--instance", options.instance]
        return subprocess.run(h.entry(*args), env=h.env, check=False).returncode  # noqa: S603
    root, h = create()
    if options.prepare:
        instructions(root, h)
        return 0
    try:
        return asyncio.run(terminal(root, h, options.era))
    finally:
        print(f"Disposable files retained for inspection: {root}")


if __name__ == "__main__":
    raise SystemExit(main())
