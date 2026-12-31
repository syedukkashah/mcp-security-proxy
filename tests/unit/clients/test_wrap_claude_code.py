"""Wrapping and unwrapping Claude Code entries (Phase 5 plan 4.3, 4.4, 4.8; ADR-0016).

Files are built with ``clients_support`` under ``tmp_path`` only.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path

import pytest
from clients_support import (
    claude_code_fixture,
    entry_named,
    http_server,
    stdio_server,
    wrap_fixture_entry,
)

from mcp_security_proxy.clients._jsonconfig import BOM
from mcp_security_proxy.clients.claude_code import ClaudeCodeAdapter
from mcp_security_proxy.clients.edit import (
    PROXY_NAME,
    WrapRefused,
    current_entry_digest,
    entry_body,
)
from mcp_security_proxy.clients.locations import OsFamily
from mcp_security_proxy.clients.model import (
    ConfigDocument,
    ConfigLocation,
    EntryState,
    Scope,
    WrapSpec,
)

WIN_PROXY = r"C:\Program Files\mcp tools\mcp-security-proxy.exe"
POSIX_PROXY = "/opt/my tools/bin/mcp-security-proxy"
SECRET = "ghp-SECRET-value"  # noqa: S105 (a fake value)


def _adapter(os_family: OsFamily = OsFamily.WINDOWS) -> ClaudeCodeAdapter:
    return ClaudeCodeAdapter(os_family)


def _spec(tmp_path: Path, scope: Scope, server_id: str = "gh", proxy: str = WIN_PROXY) -> WrapSpec:
    if scope is Scope.PROJECT:
        return WrapSpec(proxy_command=PROXY_NAME, server_id=server_id)
    return WrapSpec(
        proxy_command=proxy, server_id=server_id, policy=tmp_path / "my policies" / "policy.toml"
    )


def _documents(
    adapter: ClaudeCodeAdapter, env: dict[str, str], project: Path | None
) -> dict[Scope, ConfigDocument]:
    found: dict[Scope, ConfigDocument] = {}
    for location in adapter.locations(env, project):
        if location.path.exists():
            found[location.scope] = adapter.read(location)
    return found


@pytest.mark.parametrize("scope", [Scope.USER, Scope.LOCAL, Scope.PROJECT])
def test_wrap_then_unwrap_is_byte_identical(tmp_path: Path, scope: Scope) -> None:
    server = stdio_server("npx", ["-y", "@scope/gh"], {"TOKEN": SECRET})
    fx = claude_code_fixture(
        tmp_path,
        user_servers={"gh": server, "web": http_server("https://example.test")},
        local_servers={"gh": server},
        project_servers={"gh": server},
        other_projects={"/elsewhere": {"gh": server}},
        extra_user_data={"numStartups": 3, "tips": {"ü": True}},
    )
    adapter = _adapter()
    document = _documents(adapter, fx.env, fx.project)[scope]
    raw = document.raw
    after, record = wrap_fixture_entry(adapter, document, "gh", _spec(tmp_path, scope))

    wrapped = entry_named(after, "gh")
    assert wrapped.state is EntryState.WRAPPED_UNMANAGED
    assert wrapped.env_names == ("TOKEN",)
    body = entry_body(after, wrapped.locator)
    assert body is not None
    assert list(body) == ["type", "command", "args", "env"]  # key order kept
    assert body["env"] == {"TOKEN": SECRET}
    tail = ["--", "npx", "-y", "@scope/gh"]
    if scope is Scope.PROJECT:
        assert body["command"] == PROXY_NAME
        assert body["args"] == ["run", "--server-id", "gh", *tail]
    else:
        assert body["command"] == WIN_PROXY
        policy = str(tmp_path / "my policies" / "policy.toml")
        assert body["args"] == ["run", "--server-id", "gh", "--policy", policy, *tail]
    # Nothing but the entry changed.
    before_tree = json.loads(raw)
    after_tree = json.loads(after.raw)
    assert _without(after_tree, wrapped.locator) == _without(before_tree, wrapped.locator)

    restored = adapter.unwrap(after, record)
    assert restored == raw


def _without(tree: dict[str, object], locator: tuple[str, ...]) -> object:
    node: dict[str, object] = tree
    for key in locator[:-1]:
        node = node[key]  # type: ignore[assignment]
    node.pop(locator[-1])
    return tree


def test_local_scope_edits_only_its_project(tmp_path: Path) -> None:
    server = stdio_server("node", ["srv.js"])
    fx = claude_code_fixture(
        tmp_path,
        user_servers={"gh": server},
        local_servers={"gh": server},
        other_projects={"/elsewhere": {"gh": server}},
    )
    adapter = _adapter()
    documents = _documents(adapter, fx.env, fx.project)
    after, _ = wrap_fixture_entry(
        adapter, documents[Scope.LOCAL], "gh", _spec(tmp_path, Scope.LOCAL)
    )
    tree = json.loads(after.raw)
    assert tree["mcpServers"]["gh"] == server
    assert tree["projects"]["/elsewhere"]["mcpServers"]["gh"] == server
    assert tree["projects"][fx.project_key]["mcpServers"]["gh"]["command"] == WIN_PROXY
    assert tree["projects"][fx.project_key]["allowedTools"] == []


@pytest.mark.parametrize(
    "variant",
    [
        lambda raw: BOM + raw,
        lambda raw: raw.replace(b"\n", b"\r\n"),
        lambda raw: raw + b"\n",
        lambda raw: BOM + raw.replace(b"\n", b"\r\n") + b"\r\n",
    ],
    ids=["bom", "crlf", "newline", "all"],
)
def test_formatting_variants_survive(tmp_path: Path, variant: Callable[[bytes], bytes]) -> None:
    fx = claude_code_fixture(tmp_path, user_servers={"gh": stdio_server("npx", ["gh"])})
    fx.user_file.write_bytes(variant(fx.user_file.read_bytes()))
    adapter = _adapter()
    document = _documents(adapter, fx.env, None)[Scope.USER]
    assert document.problem is None
    after, record = wrap_fixture_entry(adapter, document, "gh", _spec(tmp_path, Scope.USER))
    assert after.problem is None
    assert after.raw.startswith(BOM) == document.raw.startswith(BOM)
    assert (b"\r\n" in after.raw) == (b"\r\n" in document.raw)
    assert after.raw.endswith(b"\n") == document.raw.endswith(b"\n")
    assert adapter.unwrap(after, record) == document.raw


@pytest.mark.parametrize(
    ("os_family", "proxy"), [(OsFamily.WINDOWS, WIN_PROXY), (OsFamily.LINUX, POSIX_PROXY)]
)
def test_proxy_paths_with_spaces(tmp_path: Path, os_family: OsFamily, proxy: str) -> None:
    fx = claude_code_fixture(
        tmp_path, user_servers={"gh": stdio_server(r"C:\Program Files\node\npx.cmd", ["a b"])}
    )
    adapter = _adapter(os_family)
    document = _documents(adapter, fx.env, None)[Scope.USER]
    after, record = wrap_fixture_entry(
        adapter, document, "gh", _spec(tmp_path, Scope.USER, proxy=proxy)
    )
    wrapped = entry_named(after, "gh")
    assert wrapped.command == proxy
    assert wrapped.args[-3:] == ("--", r"C:\Program Files\node\npx.cmd", "a b")
    assert adapter.unwrap(after, record) == document.raw


def test_project_file_never_gets_an_absolute_path(tmp_path: Path) -> None:
    fx = claude_code_fixture(tmp_path, project_servers={"gh": stdio_server("npx", ["gh"])})
    adapter = _adapter()
    document = _documents(adapter, fx.env, fx.project)[Scope.PROJECT]
    after, _ = wrap_fixture_entry(adapter, document, "gh", _spec(tmp_path, Scope.PROJECT))
    text = after.raw.decode("utf-8")
    assert str(tmp_path) not in text
    assert tmp_path.as_posix() not in text
    assert "--policy" not in text


@pytest.mark.parametrize("scope", [Scope.USER, Scope.LOCAL])
def test_user_and_local_need_absolute_proxy_and_policy(tmp_path: Path, scope: Scope) -> None:
    server = stdio_server("npx")
    fx = claude_code_fixture(tmp_path, user_servers={"gh": server}, local_servers={"gh": server})
    adapter = _adapter()
    document = _documents(adapter, fx.env, fx.project)[scope]
    entry = entry_named(document, "gh")
    policy = tmp_path / "policy.toml"
    for spec, message in (
        (WrapSpec(proxy_command=PROXY_NAME, server_id="gh", policy=policy), "absolute path"),
        (WrapSpec(proxy_command=POSIX_PROXY, server_id="gh", policy=policy), "absolute path"),
        (WrapSpec(proxy_command=WIN_PROXY, server_id="gh"), "--policy"),
        (WrapSpec(proxy_command=r"C:\tools\other.exe", server_id="gh", policy=policy), "itself"),
    ):
        with pytest.raises(WrapRefused, match=message):
            adapter.wrap(document, entry, spec)


@pytest.mark.parametrize(
    "args",
    [
        ['say "hi"', "it's", "--", "--policy", "x"],
        ["--", "run", "--server-id", "evil"],
        ["back\\slash", "tab\there", "üñí", ""],
    ],
)
def test_args_with_quotes_and_separators_round_trip(tmp_path: Path, args: list[str]) -> None:
    fx = claude_code_fixture(tmp_path, user_servers={"gh": stdio_server("cmd", ["/c", *args])})
    adapter = _adapter()
    document = _documents(adapter, fx.env, None)[Scope.USER]
    after, record = wrap_fixture_entry(adapter, document, "gh", _spec(tmp_path, Scope.USER))
    wrapped = entry_named(after, "gh")
    cut = wrapped.args.index("--")
    assert wrapped.args[cut + 1 :] == ("cmd", "/c", *args)
    assert adapter.unwrap(after, record) == document.raw


def test_entry_without_args_round_trips(tmp_path: Path) -> None:
    fx = claude_code_fixture(
        tmp_path, user_servers={"gh": {"command": "srv", "env": {"A": "1"}, "cwd": "/w"}}
    )
    adapter = _adapter()
    document = _documents(adapter, fx.env, None)[Scope.USER]
    after, record = wrap_fixture_entry(adapter, document, "gh", _spec(tmp_path, Scope.USER))
    body = entry_body(after, ("mcpServers", "gh"))
    assert body is not None
    assert list(body) == ["command", "args", "env", "cwd"]
    restored = adapter.unwrap(after, record)
    assert restored == document.raw


def test_protect_twice_is_a_no_op(tmp_path: Path) -> None:
    fx = claude_code_fixture(tmp_path, user_servers={"gh": stdio_server("npx")})
    adapter = _adapter()
    document = _documents(adapter, fx.env, None)[Scope.USER]
    after, _ = wrap_fixture_entry(adapter, document, "gh", _spec(tmp_path, Scope.USER))
    entry = entry_named(after, "gh")
    assert entry.state is EntryState.WRAPPED_UNMANAGED
    with pytest.raises(WrapRefused, match="wrapped-unmanaged"):
        adapter.wrap(after, entry, _spec(tmp_path, Scope.USER))
    # Even an entry forged to look unprotected is refused: its command is already the proxy.
    forged = entry.model_copy(update={"state": EntryState.UNPROTECTED})
    with pytest.raises(WrapRefused):
        adapter.wrap(after, forged, _spec(tmp_path, Scope.USER))


def test_refuses_problem_documents_and_foreign_entries(tmp_path: Path) -> None:
    fx = claude_code_fixture(
        tmp_path,
        user_servers={"gh": stdio_server("npx"), "web": http_server("https://x.test")},
        project_servers={"gh": stdio_server("npx")},
    )
    adapter = _adapter()
    documents = _documents(adapter, fx.env, fx.project)
    user = documents[Scope.USER]
    spec = _spec(tmp_path, Scope.USER)
    with pytest.raises(WrapRefused, match="stdio"):
        adapter.wrap(user, entry_named(user, "web"), spec)
    with pytest.raises(WrapRefused, match="another file"):
        adapter.wrap(user, entry_named(documents[Scope.PROJECT], "gh"), spec)

    fx.user_file.write_bytes(fx.user_file.read_bytes().replace(b"\n", b"\n  ", 1))
    odd = adapter.read(user.location)
    assert odd.problem is not None
    with pytest.raises(WrapRefused, match="not_round_trippable"):
        adapter.wrap(odd, entry_named(odd, "gh"), spec)

    fx.user_file.write_bytes(b"{not json")
    broken = adapter.read(user.location)
    with pytest.raises(WrapRefused, match="unparseable"):
        adapter.wrap(broken, entry_named(user, "gh"), spec)


def test_managed_scope_is_never_written(tmp_path: Path) -> None:
    managed = tmp_path / "managed-mcp.json"
    managed.write_bytes(json.dumps({"mcpServers": {"gh": stdio_server("npx")}}, indent=2).encode())
    location = ConfigLocation(
        client=ClaudeCodeAdapter().client, scope=Scope.MANAGED, path=managed, writable=False
    )
    adapter = _adapter()
    document = adapter.read(location)
    with pytest.raises(WrapRefused, match="never written"):
        adapter.wrap(document, document.entries[0], _spec(tmp_path, Scope.USER))


def test_unwrap_after_an_unrelated_change_restores_only_the_entry(tmp_path: Path) -> None:
    fx = claude_code_fixture(tmp_path, user_servers={"gh": stdio_server("npx", ["gh"])})
    adapter = _adapter()
    document = _documents(adapter, fx.env, None)[Scope.USER]
    after, record = wrap_fixture_entry(adapter, document, "gh", _spec(tmp_path, Scope.USER))
    tree = json.loads(after.raw)
    tree["numStartups"] = 99
    fx.user_file.write_bytes(json.dumps(tree, indent=2, ensure_ascii=False).encode("utf-8"))
    changed = adapter.read(after.location)
    restored = json.loads(adapter.unwrap(changed, record))
    assert restored == {"mcpServers": {"gh": stdio_server("npx", ["gh"])}, "numStartups": 99}


def test_unwrap_refuses_a_missing_entry(tmp_path: Path) -> None:
    fx = claude_code_fixture(tmp_path, user_servers={"gh": stdio_server("npx")})
    adapter = _adapter()
    document = _documents(adapter, fx.env, None)[Scope.USER]
    after, record = wrap_fixture_entry(adapter, document, "gh", _spec(tmp_path, Scope.USER))
    fx.user_file.write_bytes(json.dumps({"mcpServers": {}}, indent=2).encode("utf-8"))
    gone = adapter.read(after.location)
    assert current_entry_digest(gone, record.locator) is None
    with pytest.raises(WrapRefused, match="no longer"):
        adapter.unwrap(gone, record)
