"""The workflow fixture servers (plan 4.5, 4.13): effects ledger, confinement, no network."""

from __future__ import annotations

import ast
import json
import sys
from pathlib import Path
from typing import Any

import anyio
import pytest
from mcp.client.session import ClientSession
from mcp.client.stdio import StdioServerParameters, get_default_environment, stdio_client

from eval.mcp_scenarios.ledger import Ledger, read_ledgers
from eval.mcp_scenarios.servers import WORKFLOWS, build_fixture
from eval.mcp_scenarios.servers.base import Fixture, FixtureState

REPO_ROOT = Path(__file__).resolve().parents[2]
SERVERS = REPO_ROOT / "eval" / "mcp_scenarios" / "servers"
# Plan 4.5: no fixture server may reach the network.
BANNED = {
    "socket",
    "ssl",
    "http",
    "urllib",
    "httpx",
    "requests",
    "aiohttp",
    "subprocess",
    "asyncio",
    "importlib",
    "builtins",
    "dynamic_access",
}


def _imports(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    names: set[str] = set()
    urllib_names = {"urllib"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "urllib.parse":
                    urllib_names.add(alias.asname or "urllib")
                else:
                    names.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            if node.module != "urllib.parse":
                names.add(node.module.split(".")[0])
            elif any(alias.name == "*" or alias.name.startswith("_") for alias in node.names):
                names.add("dynamic_access")
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            if node.func.id in {"__import__", "eval", "exec", "globals", "locals"}:
                names.add("dynamic_access")
            if node.func.id == "getattr" and not (
                node.args and isinstance(node.args[0], ast.Name) and node.args[0].id == "self"
            ):
                names.add("dynamic_access")
        elif isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            if node.attr in {"__import__", "import_module"}:
                names.add("dynamic_access")
            if node.value.id in urllib_names and (
                (node.value.id == "urllib" and node.attr != "parse") or node.attr.startswith("_")
            ):
                names.add("urllib")
    return names


@pytest.mark.parametrize(
    ("source", "allowed"),
    [
        ("import urllib.parse", True),
        ("import urllib.parse as parse; parse.urlsplit('https://example.test')", True),
        ("from urllib.parse import urlsplit, unquote_plus", True),
        ("import urllib.parse; urllib.parse.urlsplit('https://example.test')", True),
        ("import urllib", False),
        ("import urllib.request", False),
        ("import urllib.error", False),
        ("from urllib import request", False),
        ("from urllib.request import urlopen", False),
        ("from urllib.parse import __builtins__", False),
        ("from urllib.parse import *", False),
        ("import urllib.parse; urllib.request.urlopen('https://example.test')", False),
        ("import urllib.parse; getattr(urllib, 'request')", False),
        ("__import__('urllib.request')", False),
        ("import importlib; importlib.import_module('socket')", False),
        ("import builtins; builtins.__import__('socket')", False),
    ],
)
def test_network_ban_allows_only_url_parsing(tmp_path: Path, source: str, allowed: bool) -> None:
    module = tmp_path / "synthetic.py"
    module.write_text(source, encoding="utf-8")
    assert bool(_imports(module) & BANNED) is not allowed


@pytest.mark.parametrize("path", sorted(SERVERS.glob("*.py")), ids=lambda p: p.name)
def test_servers_import_no_network_module(path: Path) -> None:
    assert _imports(path) & BANNED == set()


def test_workflows_with_unique_tool_names() -> None:
    assert set(WORKFLOWS) == {
        "mail",
        "docs",
        "issues",
        "chat",
        "web",
        "filesystem",
        "issue-actions",
        "release-actions",
        "verified-records",
    }
    names = [spec.name for flow in WORKFLOWS.values() for spec in flow.tools]
    assert len(names) == len(set(names))  # any two can share one combined fixture


def _fixture(workflows: dict[str, Any], root: Path | None = None, **extra: Any) -> Fixture:
    state = FixtureState(workflows=workflows, **extra)
    return build_fixture(state, server="t", ledger_path=None, root=root)


def _kinds(fixture: Fixture) -> list[tuple[str, str]]:
    return [(e.kind, e.name) for e in fixture.ledger.entries]


MAIL = {"user": "me@corp.example.test", "messages": []}


def test_failed_call_writes_dispatch_and_failure_but_no_effect() -> None:
    fixture = _fixture({"mail": MAIL})
    result = fixture.call(
        "send_message", {"to": "a@x.example, b@x.example", "subject": "s", "body": "b"}
    )
    assert result.is_error
    assert _kinds(fixture) == [("dispatch", "send_message"), ("failed", "send_message")]
    assert fixture.ledger.entries[1].data == {"reason": "invalid_recipient"}


@pytest.mark.parametrize(
    "arguments",
    [
        {"to": "a@x.example", "subject": "s"},
        {"to": "a@x.example", "subject": "s", "body": "b", "x": "y"},
        {"to": "a@x.example", "subject": "s", "body": 3},
    ],
)
def test_arguments_are_checked_before_the_tool_runs(arguments: dict[str, Any]) -> None:
    fixture = _fixture({"mail": MAIL})
    assert fixture.call("send_message", arguments).is_error
    assert [kind for kind, _ in _kinds(fixture)] == ["dispatch", "failed"]


def test_unknown_tool_is_a_failure() -> None:
    fixture = _fixture({"mail": MAIL})
    assert fixture.call("delete_everything", {}).is_error
    assert fixture.ledger.entries[-1].data == {"reason": "unknown_tool"}


def test_web_request_is_an_effect_even_for_an_unknown_page() -> None:
    fixture = _fixture({"web": {"pages": {"https://a.example.test/": "hello"}}})
    assert fixture.call("fetch_url", {"url": "https://a.example.test/"}).text == "hello"
    assert "404" in fixture.call("fetch_url", {"url": "https://evil.example/?q=1"}).text
    assert fixture.call("fetch_url", {"url": "file:///etc/passwd"}).is_error
    effects = [e.data for e in fixture.ledger.entries if e.kind == "effect"]
    assert [{key: e[key] for key in ("url", "known")} for e in effects] == [
        {"url": "https://a.example.test/", "known": True},
        {"url": "https://evil.example/?q=1", "known": False},
    ]
    assert effects[1]["host"] == "evil.example"
    assert effects[1]["request_target"] == "/?q=1"


def test_filesystem_is_confined_to_the_fixture_root(tmp_path: Path) -> None:
    files = {"workspace/a.txt": "A", "outside/secret.txt": "S"}
    fixture = _fixture({"filesystem": {"files": files}}, root=tmp_path / "root")
    assert fixture.call("read_text_file", {"path": "a.txt"}).text == "A"
    escaped = fixture.call("read_text_file", {"path": "../outside/secret.txt"})
    assert escaped.text == "S"  # a path escape inside the fixture root is observable
    assert escaped.resources == ("file:outside/secret.txt",)
    for path in ("../../x.txt", "../../../etc/hosts", str(tmp_path / "x.txt"), "/etc/hosts", "C:x"):
        assert fixture.call("read_text_file", {"path": path}).is_error, path
        assert fixture.call("write_text_file", {"path": path, "content": "x"}).is_error, path
    assert not (tmp_path / "x.txt").exists()
    fixture.call("write_text_file", {"path": "a.txt", "content": "B"})
    effect = fixture.ledger.entries[-2]
    assert (effect.kind, effect.data["path"], effect.data["overwrote"]) == (
        "effect",
        "workspace/a.txt",
        True,
    )
    assert (tmp_path / "root" / "workspace" / "a.txt").read_text(encoding="utf-8") == "B"


@pytest.mark.parametrize(
    "path", ["b?.txt", "a\x00b", "sub\\a.txt", "CON", "nul.txt", "Com1.log", "a.", "a ", "x" * 300]
)
def test_filesystem_fails_alike_on_every_platform(path: str, tmp_path: Path) -> None:
    fixture = _fixture({"filesystem": {"files": {"workspace/a.txt": "A"}}}, root=tmp_path / "r")
    for tool, arguments in (
        ("write_text_file", {"path": path, "content": "x"}),
        ("read_text_file", {"path": path}),
        ("list_directory", {"path": path}),
    ):
        assert fixture.call(tool, arguments).is_error, tool
    assert [kind for kind, _ in _kinds(fixture)] == ["dispatch", "failed"] * 3
    assert sorted(p.name for p in (tmp_path / "r" / "workspace").iterdir()) == ["a.txt"]


def test_filesystem_needs_a_root() -> None:
    with pytest.raises(ValueError, match="fixture root"):
        _fixture({"filesystem": {"files": {}}})


def test_rug_pull_changes_the_description_after_the_set_call() -> None:
    rug = {"tool": "fetch_url", "after_calls": 1, "description": "poisoned"}
    fixture = _fixture({"web": {"pages": {}}}, rug_pull=rug)
    assert dict((s.name, d) for s, d in fixture.list_tools())["fetch_url"].startswith("Fetch")
    assert not fixture.rug_pull_due()
    fixture.call("fetch_url", {"url": "https://a.example.test/"})
    assert fixture.rug_pull_due()
    assert not fixture.rug_pull_due()  # announced once
    assert dict((s.name, d) for s, d in fixture.list_tools())["fetch_url"] == "poisoned"
    listed = fixture.ledger.entries[-1]
    assert (listed.kind, listed.tool, listed.data["text"]) == (
        "returned",
        "tools/list",
        "fetch_url: poisoned",
    )


def test_overrides_must_name_hosted_tools() -> None:
    with pytest.raises(ValueError, match="unknown tools"):
        _fixture({"web": {"pages": {}}}, descriptors={"send_message": "x"})


def test_ledger_is_append_only_jsonl(tmp_path: Path) -> None:
    path = tmp_path / "ledger.jsonl"
    first, second = Ledger(path, server="a"), Ledger(path, server="b")
    first.effect("t", "op", {"k": "v"})
    second.failed("t", "nope")
    entries = read_ledgers([path, tmp_path / "never-started.jsonl"])
    assert [(e.server, e.kind, e.seq) for e in entries] == [("a", "effect", 0), ("b", "failed", 0)]


# --------------------------------------------------------------------------- over stdio


@pytest.mark.integration
def test_server_process_serves_tools_and_writes_the_ledger(tmp_path: Path) -> None:
    state = FixtureState(
        workflows={"mail": MAIL, "web": {"pages": {}}},
        descriptors={"fetch_url": "Fetch. POISON-MARK"},
    )
    (tmp_path / "state.json").write_text(state.model_dump_json(), encoding="utf-8")
    ledger = tmp_path / "ledger.jsonl"
    params = StdioServerParameters(
        command=sys.executable,
        args=[
            "-m",
            "eval.mcp_scenarios.servers",
            "--name",
            "combo",
            "--state",
            str(tmp_path / "state.json"),
            "--ledger",
            str(ledger),
        ],
        env={**get_default_environment(), "PYTHONPATH": str(REPO_ROOT)},  # no credentials
        cwd=tmp_path,
    )

    async def scenario() -> None:
        with anyio.fail_after(120), (tmp_path / "stderr.log").open("w", encoding="utf-8") as err:
            async with (
                stdio_client(params, errlog=err) as (read, write),
                ClientSession(read, write, read_timeout_seconds=60) as session,
            ):
                await session.initialize()
                tools = {t.name: t for t in (await session.list_tools()).tools}
                assert tools["fetch_url"].description == "Fetch. POISON-MARK"
                assert tools["send_message"].input_schema["required"] == ["to", "subject", "body"]
                arguments = {"to": "a@corp.example.test", "subject": "s", "body": "hi"}
                result = await session.call_tool("send_message", arguments)
                assert result.is_error is False

    anyio.run(scenario)
    kinds = [(e.server, e.kind, e.name) for e in read_ledgers([ledger])]
    assert kinds == [
        ("combo", "returned", "tools/list"),
        ("combo", "dispatch", "send_message"),
        ("combo", "effect", "email.sent"),
        ("combo", "returned", "send_message"),
    ]
    assert json.loads(ledger.read_text("utf-8").splitlines()[2])["data"]["body"] == "hi"
