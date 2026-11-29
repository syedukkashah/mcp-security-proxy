"""End to end: protect, start the wrapped entry through the real proxy, restore (ADR-0016).

For every client and writable scope (``clients_cases.CASES``), in a throwaway root where every
environment override points (``onboarding_support.Sandbox``):

1. ``protect`` runs in-process with a scripted prompter: yes to one server, no to another.
2. The wrapped entry is started exactly as the client would start it, with the command,
   arguments and environment read from the written file. The proxy is the installed console
   script and its upstream a fixture stdio server. Under the starter policy an unruled tool
   call waits for approval and the fixture tool never runs (Phase 5 plan section 7, exit
   criterion 4). Nobody approves it.
3. No configuration content appears in the proxy's events or log lines; backups and state are
   user-only on POSIX (exit criterion 8).
4. ``restore`` gives back the original file, byte-identical by SHA-256 (exit criterion 5).

The other tests cover restore after an unrelated edit, running protect and restore twice, and
an edited wrapped entry (plan 4.9 and 4.10; exit criteria 5 and 6) for every case.
"""

from __future__ import annotations

import dataclasses
import json
import os
import sys
import tempfile
from pathlib import Path
from typing import Any

import anyio
import pytest
import tomlkit
from clients_cases import CASE_IDS, CASES, Case, Written, parsed_entry, read_document
from clients_fakes import FakePrompter
from clients_support import ServerSpec, json_text
from onboarding_support import (
    ConsentPrompter,
    Launch,
    Sandbox,
    installed_proxy,
    leaked,
    posix_mode_problems,
    wrapped_entry,
)
from test_flow_support import ARG_SECRET, ENV_SECRET, make_context, snapshot
from transport_support import (
    HANDSHAKE,
    LOG_ENV,
    fixture,
    invocations,
    open_session,
    run_scenario,
    starts,
    texts,
)

from mcp_security_proxy.clients.edit import PROXY_NAME
from mcp_security_proxy.clients.flow import EXIT_FAILED, EXIT_OK, FlowContext, protect, restore
from mcp_security_proxy.clients.model import Scope, sha256_hex
from mcp_security_proxy.clients.state import load_state
from mcp_security_proxy.escalation.client import ControlClient
from mcp_security_proxy.escalation.discovery import candidates

pytestmark = pytest.mark.integration

PENDING_TIMEOUT = 60.0
ARG_WITH_QUOTES = 'label "with quotes" -- and spaces'


def _servers(log: Path) -> dict[str, ServerSpec]:
    benign = str(fixture("benign"))
    return {
        "guarded": {
            "command": sys.executable,
            "args": [benign, ARG_WITH_QUOTES, f"--token={ARG_SECRET}"],
            "env": {LOG_ENV: str(log), "API_TOKEN": ENV_SECRET},
        },
        "skipped": {"command": sys.executable, "args": [benign], "env": {LOG_ENV: str(log)}},
    }


@dataclasses.dataclass(frozen=True)
class Setup:
    case: Case
    written: Written
    sandbox: Sandbox
    ctx: FlowContext
    original: bytes
    locators: dict[str, tuple[str, ...]]  # server name -> locator in the file


def _setup(tmp_path: Path, case: Case) -> Setup:
    root = tmp_path / "root"
    written = case.write(root, _servers(tmp_path / "invocations.jsonl"))
    sandbox = Sandbox.create(root, written.env)
    # The context protect gets from the CLI, but with the adapters kept inside the root.
    ctx = dataclasses.replace(
        make_context(root, written.env, written.project, proxy=installed_proxy()),
        policy_path=sandbox.policy_path,
        data_root=sandbox.data_root,
    )
    document = read_document(case, written)
    locators = {entry.name: entry.locator for entry in document.entries}
    assert set(locators) == {"guarded", "skipped"}
    return Setup(case, written, sandbox, ctx, written.path.read_bytes(), locators)


def _protect(setup: Setup, *names: str) -> ConsentPrompter:
    prompter = ConsentPrompter(frozenset(names))
    assert protect(setup.ctx, prompter, dry_run=False) == EXIT_OK, prompter.text
    return prompter


# --- the full path through the real proxy ------------------------------------------------------


def _approval_root(runtime: Path) -> Path:
    # escalation.discovery.default_root() under the proxy's temporary directory.
    suffix = "" if sys.platform == "win32" else f"-{os.geteuid()}"
    return runtime / f"mcp-security-proxy-approval{suffix}"


def _pending_entries(runtime: Path) -> list[dict[str, Any]]:
    root = _approval_root(runtime)
    if not root.is_dir():
        return []
    for instance in candidates(root):
        try:
            listing = ControlClient(instance).request("list", cursor=0)
        except (OSError, ValueError):
            continue  # the endpoint is still starting
        entries = listing.get("entries")
        if listing.get("result") == "ok" and isinstance(entries, list) and entries:
            return entries
    return []


def _call_unruled_tool(launch: Launch, sandbox: Sandbox, runtime: Path, errlog: Path) -> list:
    """Start ``launch`` as a client would, call an unruled tool, return the pending approvals."""
    temp = {name: str(runtime) for name in ("TEMP", "TMP", "TMPDIR")}
    # A client merges the entry's own env over the environment it inherited.
    env = {**sandbox.env, **temp, **launch.env}
    pending: list[dict[str, Any]] = []

    async def scenario() -> None:
        async with open_session(
            [launch.command, *launch.args], env=env, era=HANDSHAKE, errlog=errlog
        ) as session:
            listed = await session.list_tools()
            assert "read_file" in {tool.name for tool in listed.tools}
            finished: list[Any] = []

            async def call() -> None:
                finished.append(await session.call_tool("read_file", {"path": "notes.txt"}))

            async with anyio.create_task_group() as group:
                group.start_soon(call)
                with anyio.fail_after(PENDING_TIMEOUT):
                    while not pending:
                        if finished:
                            raise AssertionError(
                                f"the call ended without an approval: {texts(finished[0])}"
                            )
                        pending.extend(await anyio.to_thread.run_sync(_pending_entries, runtime))
                        await anyio.sleep(0.1)
                # Leave the call unanswered: it is withdrawn when the session closes.
                group.cancel_scope.cancel()

    run_scenario(scenario)
    return pending


@pytest.mark.parametrize("case", CASES, ids=CASE_IDS)
def test_protect_run_through_the_proxy_then_restore(tmp_path: Path, case: Case) -> None:
    setup = _setup(tmp_path, case)
    path = setup.written.path
    skipped_before = parsed_entry(path, setup.locators["skipped"])
    guarded_before = parsed_entry(path, setup.locators["guarded"])

    prompter = _protect(setup, "guarded")

    records = load_state(setup.ctx.data_root).records
    assert len(records) == 1, prompter.text
    [record] = records
    assert (record.name, record.server_id, record.scope) == ("guarded", "guarded", case.scope)
    assert parsed_entry(path, setup.locators["skipped"]) == skipped_before
    assert setup.ctx.policy_path.is_file()  # the starter policy
    launch = wrapped_entry(record)
    if case.scope is Scope.PROJECT:
        # No machine path in a project file (plan 4.3, 4.4).
        assert launch.command == PROXY_NAME
        assert "--policy" not in launch.args
    else:
        assert launch.command == installed_proxy()
        assert launch.args[3:5] == ["--policy", str(setup.ctx.policy_path)]
    assert launch.args[launch.args.index("--") + 1 :] == [
        guarded_before["command"],
        *guarded_before["args"],  # type: ignore[misc]
    ]
    assert launch.env == guarded_before["env"]
    assert ENV_SECRET not in prompter.text
    assert ARG_SECRET not in prompter.text

    log = tmp_path / "invocations.jsonl"
    errlog = tmp_path / "proxy-stderr.log"
    with tempfile.TemporaryDirectory(prefix="p5-") as runtime:
        pending = _call_unruled_tool(launch, setup.sandbox, Path(runtime), errlog)
    assert [entry["state"] for entry in pending] == ["pending"]
    assert len(starts(log)) == 1, "the fixture server did not start through the proxy"
    assert invocations(log) == [], "the unapproved tool ran"

    # No configuration content in any event or log line (exit criterion 8).
    events = sorted(setup.sandbox.state_dir.rglob("*.jsonl"))
    assert events, "the proxy wrote no events inside the sandbox"
    written_by_proxy = "".join(p.read_text("utf-8") for p in [*events, errlog] if p.exists())
    secrets = [ENV_SECRET, ARG_SECRET, ARG_WITH_QUOTES, str(log), str(fixture("benign"))]
    assert leaked(written_by_proxy, [*secrets, str(path), sys.executable]) == []
    if os.name != "nt":
        assert posix_mode_problems(setup.ctx.data_root) == []

    restored = FakePrompter.scripted([True, True])
    assert restore(setup.ctx, restored) == EXIT_OK, restored.text
    assert sha256_hex(path.read_bytes()) == sha256_hex(setup.original)
    assert load_state(setup.ctx.data_root).records == ()


# --- restore and protect edge cases, per client and scope ---------------------------------------


def _edit_json(raw: bytes, change: Any) -> bytes:
    data = json.loads(raw)
    change(data)
    return json_text(data).encode("utf-8")


def _unrelated_edit(path: Path, raw: bytes) -> bytes:
    """``raw`` with a setting added outside every server entry, as a client might write it."""
    if path.suffix == ".toml":
        return raw + b"\n[unrelated]\nadded = true\n"
    return _edit_json(raw, lambda data: data.__setitem__("unrelatedSetting", {"added": True}))


def _edit_wrapped_args(path: Path, locator: tuple[str, ...]) -> None:
    """Append an argument to the entry at ``locator``, as a user editing the file would."""
    raw = path.read_bytes()
    if path.suffix == ".toml":
        document = tomlkit.parse(raw.decode("utf-8"))
        node: Any = document
        for key in locator:
            node = node[key]
        node["args"].append("--verbose")
        path.write_bytes(tomlkit.dumps(document).encode("utf-8"))
        return

    def change(data: Any) -> None:
        for key in locator:
            data = data[key]
        data["args"].append("--verbose")

    path.write_bytes(_edit_json(raw, change))


@pytest.mark.parametrize("case", CASES, ids=CASE_IDS)
def test_restore_after_an_unrelated_edit_restores_the_entry_only(
    tmp_path: Path, case: Case
) -> None:
    setup = _setup(tmp_path, case)
    path = setup.written.path
    _protect(setup, "guarded")
    path.write_bytes(_unrelated_edit(path, path.read_bytes()))

    prompter = FakePrompter.scripted([True, True])
    assert restore(setup.ctx, prompter) == EXIT_OK, prompter.text

    # The original file plus the same unrelated edit, nothing else.
    assert path.read_bytes() == _unrelated_edit(path, setup.original)
    assert load_state(setup.ctx.data_root).records == ()


@pytest.mark.parametrize("case", CASES, ids=CASE_IDS)
def test_protect_and_restore_twice_change_nothing_the_second_time(
    tmp_path: Path, case: Case
) -> None:
    setup = _setup(tmp_path, case)
    root = setup.sandbox.root
    _protect(setup, "guarded", "skipped")
    assert len(load_state(setup.ctx.data_root).records) == 2
    after_protect = snapshot(root)

    again = FakePrompter.scripted([])  # nothing left to ask
    assert protect(setup.ctx, again, dry_run=False) == EXIT_OK
    assert snapshot(root) == after_protect
    assert 'Already protected: "guarded"' in again.text

    yes = ConsentPrompter(frozenset())
    assert restore(setup.ctx, yes) == EXIT_OK, yes.text
    assert setup.written.path.read_bytes() == setup.original
    after_restore = snapshot(root)

    second = FakePrompter.scripted([])
    assert restore(setup.ctx, second) == EXIT_OK
    assert snapshot(root) == after_restore
    assert "Nothing to restore." in second.text


@pytest.mark.parametrize("case", CASES, ids=CASE_IDS)
def test_edited_wrapped_entry_is_refused_without_force(tmp_path: Path, case: Case) -> None:
    setup = _setup(tmp_path, case)
    _protect(setup, "guarded")
    _edit_wrapped_args(setup.written.path, setup.locators["guarded"])
    before = snapshot(setup.sandbox.root)

    prompter = FakePrompter.scripted([])  # refused before any question
    assert restore(setup.ctx, prompter) == EXIT_FAILED

    assert snapshot(setup.sandbox.root) == before
    assert "--force" in prompter.text
    assert len(load_state(setup.ctx.data_root).records) == 1
