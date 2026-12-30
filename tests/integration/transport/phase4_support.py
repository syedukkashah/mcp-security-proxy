"""Disposable real-entry-point harness for P4-03 and its manual terminal check.

Only directory selection is injected: platformdirs uses native Windows known folders rather
than environment overrides. The bootstrap confines state and tempfile discovery before the
real entry point imports the CLI. Policy, transport, SDK, approval and intent are unmodified.
No default discovery or real client configuration is consulted.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import mcp_types as types
from transport_support import ProxyFiles, direct_command, fixture_env, open_session, read_jsonl

from mcp_security_proxy.escalation.client import ControlClient
from mcp_security_proxy.escalation.discovery import candidates

BOOTSTRAP = """
import os, pathlib, platformdirs, runpy, sys, tempfile
tempfile.tempdir = os.environ['P4_FIXTURE_TEMP']
platformdirs.user_state_path = lambda *a, **k: pathlib.Path(os.environ['P4_FIXTURE_STATE'])
sys.argv = ['mcp_security_proxy', *sys.argv[1:]]
runpy.run_module('mcp_security_proxy', run_name='__main__', alter_sys=True)
"""

POLICY = """
version = 1
[defaults]
# Tests of other layers; the ADR-0024 flow layer is tested with adversarial-flow.toml.
untrusted_flow = "off"
unknown_tool = "block"
changed_tool = "block"
hint_raises_to = "escalate"
[[servers]]
id = "benign"
trust = "untrusted"
[[rules]]
id = "read"
server = "benign"
tool = "read_file"
impact = "read"
action = "allow"
[[rules]]
id = "write"
server = "benign"
tool = "write_file"
impact = "write"
action = "escalate"
[[rules]]
id = "send"
server = "benign"
tool = "send_email"
impact = "send"
action = "{send_action}"
[[rules]]
id = "delete"
server = "benign"
tool = "delete_file"
impact = "high_impact"
action = "block"
{sections}
"""

WRITE = {"path": "synthetic.txt", "content": "P4_PRIVATE_ARGUMENT"}
SEND = {"to": "unnamed@example.test", "subject": "synthetic", "body": "P4_PRIVATE_BODY"}


@dataclass
class Phase4Process:
    files: ProxyFiles
    env: dict[str, str]

    @classmethod
    def prepare(
        cls,
        root: Path,
        runtime: Path,
        *,
        approval: str = 'mode = "secure"',
        intent: str | None = None,
        send_action: str = "escalate",
    ) -> Phase4Process:
        root.mkdir(parents=True, exist_ok=True)
        runtime.mkdir(parents=True, exist_ok=True)
        sections = f"[approval]\n{approval}\n"
        if intent is not None:
            sections += f"[intent]\n{intent}\n"
        (root / "policy.toml").write_text(
            POLICY.format(send_action=send_action, sections=sections), encoding="utf-8"
        )
        files = ProxyFiles(root)
        env = fixture_env(files.log)
        # Discard inherited client session identity; every scenario explicitly uses this key.
        env.update(
            P4_FIXTURE_TEMP=str(runtime),
            P4_FIXTURE_STATE=str(root / "state"),
            CLAUDE_CODE_SESSION_ID="p4-synthetic-session",
        )
        return cls(files, env)

    def entry(self, *args: str) -> list[str]:
        return [sys.executable, "-c", BOOTSTRAP, *args]

    def command(self) -> list[str]:
        return self.entry(
            "run",
            "--server-id",
            "benign",
            "--policy",
            str(self.files.root / "policy.toml"),
            "--events",
            str(self.files.events),
            "--pins",
            str(self.files.pins),
            "--",
            *direct_command("benign"),
        )

    def session(self, era: str, callback: Any = None) -> Any:
        return open_session(
            self.command(),
            env=self.env,
            era=era,
            errlog=self.files.errlog,
            elicitation_callback=callback,
        )

    def controls(self) -> list[ControlClient]:
        suffix = "" if sys.platform == "win32" else f"-{os.geteuid()}"
        root = Path(self.env["P4_FIXTURE_TEMP"]) / f"mcp-security-proxy-approval{suffix}"
        return [ControlClient(instance) for instance in candidates(root)]

    def control(self) -> ControlClient:
        clients = self.controls()
        assert len(clients) == 1, "Expected exactly one disposable proxy instance"
        client = clients[0]
        assert client.request("mode_status")["result"] == "ok"
        return client

    def hook(self, prompt: str, *, session_id: str = "p4-synthetic-session") -> None:
        completed = subprocess.run(  # noqa: S603 - fixed local entry point, synthetic stdin
            self.entry("hook", "user-prompt", "--client", "claude-code"),
            input=json.dumps({"session_id": session_id, "prompt": prompt}).encode(),
            capture_output=True,
            env=self.env,
            timeout=30,
            check=False,
        )
        assert (completed.returncode, completed.stdout, completed.stderr) == (0, b"", b"")

    def calls(self) -> list[dict[str, Any]]:
        return [e for e in read_jsonl(self.files.events) if e["event_type"] == "call_checked"]

    def assert_private(self, *values: str) -> None:
        # Invocation logs intentionally contain synthetic inputs; they are the upstream oracle,
        # not proxy telemetry. Policy files are likewise explicit fixture inputs.
        paths = [self.files.events, self.files.errlog]
        paths += list(Path(self.env["P4_FIXTURE_STATE"]).rglob("*.json"))
        paths += list(Path(self.env["P4_FIXTURE_TEMP"]).rglob("instance.json"))
        for path in paths:
            data = path.read_text(encoding="utf-8") if path.exists() else ""
            for value in values:
                assert value not in data, f"Private synthetic value leaked into {path.name}"


def code_of(form: types.ElicitRequestFormParams) -> str:
    return form.message.splitlines()[0].removeprefix("Approval code: ")


def form_of(pending: types.InputRequiredResult) -> types.ElicitRequestFormParams:
    assert len(pending.input_requests) == 1
    form = next(iter(pending.input_requests.values())).params
    assert isinstance(form, types.ElicitRequestFormParams)
    return form


def answer(form: types.ElicitRequestFormParams, action: str = "accept") -> types.ElicitResult:
    return types.ElicitResult(action=action, content={"approval_code": code_of(form)})


async def accept(context: Any, form: Any) -> types.ElicitResult:
    return answer(form)


async def call(session: Any, name: str = "write_file", arguments: Any = None, **kwargs: Any) -> Any:
    return await session.call_tool(
        name, WRITE if arguments is None else arguments, allow_input_required=True, **kwargs
    )


async def retry(
    session: Any,
    pending: Any,
    name: str = "write_file",
    arguments: Any = None,
    *,
    action: str = "accept",
) -> Any:
    return await call(
        session,
        name,
        arguments,
        request_state=pending.request_state,
        input_responses={next(iter(pending.input_requests)): answer(form_of(pending), action)},
    )


def inspect_one(client: ControlClient) -> dict[str, Any]:
    listing = client.request("list", cursor=0)
    assert listing["result"] == "ok"
    entries = listing["entries"]
    assert isinstance(entries, list)
    assert len(entries) == 1
    inspected = client.request("inspect", entry_id=entries[0]["entry_id"])
    assert inspected["result"] == "ok"
    return inspected


def grant(client: ControlClient, inspected: dict[str, Any]) -> dict[str, object]:
    return client.request(
        "grant",
        entry_id=inspected["entry_id"],
        basis=inspected["basis"],
        revision=inspected["revision"],
    )


def strengthen(client: ControlClient) -> None:
    status = client.request("mode_status")
    prepared = client.request("mode_prepare", target="terminal-only", revision=status["revision"])
    assert prepared["result"] == "prepared"
    assert (
        client.request(
            "mode_commit",
            prepared_id=prepared["prepared_id"],
            revision=status["revision"],
            confirmed=False,
        )["result"]
        == "applied"
    )
