"""Reading Claude Desktop's ``claude_desktop_config.json`` (ADR-0016, note on revision 2).

``clients_support`` has no Claude Desktop builder; the files here use its JSON writer and
server shapes, under ``tmp_path`` only.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from clients_support import isolated_environment, json_text

from mcp_security_proxy.clients.claude_desktop import ClaudeDesktopAdapter
from mcp_security_proxy.clients.locations import OsFamily
from mcp_security_proxy.clients.model import (
    ClientId,
    EntryReason,
    EntryState,
    Scope,
    Transport,
    WrapSpec,
)

SECRET = "sk-desktop-SECRET"  # noqa: S105 (a fake value the tests look for)


def _desktop_files(tmp_path: Path) -> tuple[dict[str, str], Path, Path]:
    env = isolated_environment(tmp_path / "home")
    msix = Path(env["LOCALAPPDATA"]) / "Claude-Data" / "claude_pkg1" / "claude_desktop_config.json"
    roaming = Path(env["APPDATA"]) / "Claude" / "claude_desktop_config.json"
    msix.parent.mkdir(parents=True)
    msix.write_bytes(
        json_text(
            {
                "mcpServers": {
                    # Claude Desktop writes no "type" key.
                    "fs": {"command": "npx", "args": ["-y", "fs"], "env": {"KEY": SECRET}},
                    "web": {"url": "https://example.test/mcp"},
                },
                "globalShortcut": "",
            }
        ).encode("utf-8")
    )
    roaming.parent.mkdir(parents=True)
    roaming.write_bytes(
        json_text({"mcpServers": {"fs": {"command": "uvx", "args": ["fs"]}}}).encode("utf-8")
    )
    return env, msix, roaming


def test_reads_every_installation_and_leaves_files_untouched(tmp_path: Path) -> None:
    env, msix, roaming = _desktop_files(tmp_path)
    before = {p: p.read_bytes() for p in (msix, roaming)}
    adapter = ClaudeDesktopAdapter(OsFamily.WINDOWS)
    documents = adapter.resolve([adapter.read(x) for x in adapter.locations(env, None)])
    assert {p: p.read_bytes() for p in (msix, roaming)} == before

    first, second = documents
    assert first.location.path == msix
    assert second.location.path == roaming
    assert all(d.location.scope is Scope.USER and d.writable for d in documents)
    fs, web = first.entries
    assert fs.client is ClientId.CLAUDE_DESKTOP
    assert (fs.transport, fs.state, fs.env_names) == (
        Transport.STDIO,
        EntryState.UNPROTECTED,
        ("KEY",),
    )
    assert fs.settings == {}
    assert (web.transport, web.reason) == (Transport.REMOTE, EntryReason.REMOTE)
    # Separate installations never shadow each other.
    assert all(e.effective for d in documents for e in d.entries)
    assert SECRET not in repr(first)
    assert SECRET not in fs.model_dump_json()


def test_crlf_and_trailing_newline_round_trip(tmp_path: Path) -> None:
    env, msix, _ = _desktop_files(tmp_path)
    msix.write_bytes(msix.read_bytes().replace(b"\n", b"\r\n") + b"\r\n")
    adapter = ClaudeDesktopAdapter(OsFamily.WINDOWS)
    document = adapter.read(adapter.locations(env, None)[0])
    assert document.problem is None


def test_duplicate_keys_are_unparseable(tmp_path: Path) -> None:
    env, msix, _ = _desktop_files(tmp_path)
    msix.write_bytes(b'{\n  "mcpServers": {\n    "a": {},\n    "a": {}\n  }\n}')
    adapter = ClaudeDesktopAdapter(OsFamily.WINDOWS)
    document = adapter.read(adapter.locations(env, None)[0])
    assert document.problem is EntryReason.UNPARSEABLE
    assert document.entries == ()


def test_wrap_and_unwrap_are_not_implemented(tmp_path: Path) -> None:
    env, _, _ = _desktop_files(tmp_path)
    adapter = ClaudeDesktopAdapter(OsFamily.WINDOWS)
    document = adapter.read(adapter.locations(env, None)[0])
    with pytest.raises(NotImplementedError):
        adapter.wrap(document, document.entries[0], WrapSpec(proxy_command="p", server_id="fs"))
    with pytest.raises(NotImplementedError):
        adapter.unwrap(document, None)  # type: ignore[arg-type]
