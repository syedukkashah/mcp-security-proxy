"""Wrapping and unwrapping Claude Desktop and Gemini CLI entries (ADR-0016; plan 4.3-4.5, 4.8).

Both use the JSON editor of ``clients.edit``; the Claude Code tests cover its formatting and
argument cases in depth. Files live under ``tmp_path`` only.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from clients_support import (
    entry_named,
    gemini_fixture,
    isolated_environment,
    json_text,
    stdio_server,
    wrap_fixture_entry,
)

from mcp_security_proxy.clients._jsonconfig import BOM
from mcp_security_proxy.clients.claude_desktop import ClaudeDesktopAdapter
from mcp_security_proxy.clients.edit import (
    PROXY_NAME,
    WrapRefused,
    entry_body,
)
from mcp_security_proxy.clients.gemini import GeminiAdapter
from mcp_security_proxy.clients.locations import OsFamily
from mcp_security_proxy.clients.model import (
    ConfigDocument,
    EntryState,
    Scope,
    WrapSpec,
)

# A Windows path: every adapter that wraps with it uses OsFamily.WINDOWS, on any host.
PROXY = r"C:\Program Files\mcp tools\mcp-security-proxy.exe"


def _user_spec(tmp_path: Path, server_id: str) -> WrapSpec:
    return WrapSpec(
        proxy_command=PROXY, server_id=server_id, policy=tmp_path / "my policies" / "policy.toml"
    )


# --- Claude Desktop ------------------------------------------------------------------------------


def _desktop(tmp_path: Path) -> tuple[ClaudeDesktopAdapter, Path, bytes]:
    env = isolated_environment(tmp_path / "home")
    path = Path(env["LOCALAPPDATA"]) / "Claude-Data" / "claude_pkg1" / "claude_desktop_config.json"
    path.parent.mkdir(parents=True)
    raw = json_text(
        {
            "mcpServers": {
                # Claude Desktop writes no "type" key.
                "fs": {"command": "npx", "args": ["-y", "fs", "C:\\My Files"], "env": {}},
            },
            "preferences": {"x": 1},
        }
    ).encode("utf-8")
    path.write_bytes(raw)
    adapter = ClaudeDesktopAdapter(OsFamily.WINDOWS)
    assert adapter.locations(env, None)[0].path == path
    return adapter, path, raw


@pytest.mark.parametrize("variant", [lambda b: b, lambda b: BOM + b.replace(b"\n", b"\r\n")])
def test_desktop_wrap_then_unwrap_is_byte_identical(tmp_path: Path, variant: object) -> None:
    adapter, path, raw = _desktop(tmp_path)
    raw = variant(raw)  # type: ignore[operator]
    path.write_bytes(raw)
    document = adapter.read(adapter.locations(isolated_environment(tmp_path / "home"), None)[0])
    after, record = wrap_fixture_entry(adapter, document, "fs", _user_spec(tmp_path, "fs"))
    entry = entry_named(after, "fs")
    assert entry.state is EntryState.WRAPPED_UNMANAGED
    assert entry.command == PROXY
    assert entry.args[:2] == ("run", "--server-id")
    assert entry.args[-5:] == ("--", "npx", "-y", "fs", r"C:\My Files")
    body = entry_body(after, entry.locator)
    assert body is not None
    assert list(body) == ["command", "args", "env"]
    assert adapter.unwrap(after, record) == raw


def test_desktop_user_file_needs_absolute_paths(tmp_path: Path) -> None:
    adapter, _, _ = _desktop(tmp_path)
    document = adapter.read(adapter.locations(isolated_environment(tmp_path / "home"), None)[0])
    with pytest.raises(WrapRefused, match="absolute path"):
        adapter.wrap(
            document,
            entry_named(document, "fs"),
            WrapSpec(proxy_command=PROXY_NAME, server_id="fs", policy=tmp_path / "p.toml"),
        )


# --- Gemini CLI ----------------------------------------------------------------------------------


def _gemini_documents(env: dict[str, str], project: Path) -> dict[Scope, list[ConfigDocument]]:
    adapter = GeminiAdapter()
    found: dict[Scope, list[ConfigDocument]] = {}
    for location in adapter.locations(env, project):
        if location.path.exists():
            found.setdefault(location.scope, []).append(adapter.read(location))
    return found


def test_gemini_name_with_underscore_is_kept(tmp_path: Path) -> None:
    fx = gemini_fixture(tmp_path, user_servers={"my server!": stdio_server("node")})
    adapter = GeminiAdapter(OsFamily.WINDOWS)
    (document,) = _gemini_documents(fx.env, fx.project)[Scope.USER]
    after, _ = wrap_fixture_entry(
        adapter, document, "my server!", _user_spec(tmp_path, "my-server")
    )
    assert list(json.loads(after.raw)["mcpServers"]) == ["my server!"]


def test_gemini_comments_and_system_files_are_refused(tmp_path: Path) -> None:
    fx = gemini_fixture(
        tmp_path,
        user_servers={"u": stdio_server("node")},
        system_servers={"s": stdio_server("node")},
        comments=True,
    )
    adapter = GeminiAdapter(OsFamily.WINDOWS)
    documents = _gemini_documents(fx.env, fx.project)
    (user,) = documents[Scope.USER]
    with pytest.raises(WrapRefused):
        adapter.wrap(user, entry_named(user, "u"), _user_spec(tmp_path, "u"))
    (system,) = documents[Scope.SYSTEM]
    with pytest.raises(WrapRefused, match="never written"):
        adapter.wrap(system, entry_named(system, "s"), _user_spec(tmp_path, "s"))
    assert fx.user_file.read_bytes() == user.raw


def test_adapters_refuse_documents_of_another_client(tmp_path: Path) -> None:
    fx = gemini_fixture(tmp_path, user_servers={"u": stdio_server("node")})
    (document,) = _gemini_documents(fx.env, fx.project)[Scope.USER]
    with pytest.raises(WrapRefused, match="another client"):
        ClaudeDesktopAdapter().wrap(document, entry_named(document, "u"), _user_spec(tmp_path, "u"))
