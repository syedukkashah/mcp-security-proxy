"""Reading Gemini CLI ``settings.json`` files (ADR-0016; kickoff spike row 10, decision D3)."""

from __future__ import annotations

from pathlib import Path

import pytest
from clients_support import gemini_fixture, gemini_settings_text

from mcp_security_proxy.clients.gemini import GeminiAdapter
from mcp_security_proxy.clients.model import (
    ConfigDocument,
    EntryReason,
    EntryState,
    Scope,
    Transport,
    WrapSpec,
)

SECRET = "gemini-SECRET"  # noqa: S105 (a fake value the tests look for)


def _snapshot(root: Path) -> dict[Path, bytes]:
    return {p: p.read_bytes() for p in root.rglob("*") if p.is_file()}


def _server(command: str, *args: str) -> dict[str, object]:
    return {"command": command, "args": list(args), "env": {"KEY": SECRET}}


def _read_all(
    env: dict[str, str], project: Path | None, adapter: GeminiAdapter | None = None
) -> list[ConfigDocument]:
    adapter = adapter or GeminiAdapter()
    documents = [adapter.read(x) for x in adapter.locations(env, project) if x.path.exists()]
    return adapter.resolve(documents)


def _entry(documents: list[ConfigDocument], path: Path, name: str):  # type: ignore[no-untyped-def]
    document = next(d for d in documents if d.location.path == path)
    return next(e for e in document.entries if e.name == name)


def test_user_project_and_system_files(tmp_path: Path) -> None:
    fx = gemini_fixture(
        tmp_path,
        user_servers={
            "u": {**_server("node", "u.js"), "trust": True, "includeTools": ["a"], "cwd": "/w"}
        },
        project_servers={
            "p": _server("npx", "p"),
            "h": {"httpUrl": "https://example.test/mcp", "headers": {"Authorization": SECRET}},
        },
        system_servers={"s": _server("sys-srv")},
    )
    before = _snapshot(tmp_path)
    documents = _read_all(fx.env, fx.project)
    assert _snapshot(tmp_path) == before

    u = _entry(documents, fx.user_file, "u")
    assert (u.scope, u.state, u.env_names) == (Scope.USER, EntryState.UNPROTECTED, ("KEY",))
    assert u.settings == {"trust": True, "includeTools": ["a"], "cwd": "/w"}
    p = _entry(documents, fx.project_file, "p")
    assert (p.scope, p.state) == (Scope.PROJECT, EntryState.UNPROTECTED)
    h = _entry(documents, fx.project_file, "h")
    assert (h.transport, h.reason) == (Transport.REMOTE, EntryReason.REMOTE)
    s = _entry(documents, fx.system_file, "s")
    assert (s.scope, s.state, s.reason) == (
        Scope.SYSTEM,
        EntryState.NOT_SUPPORTED,
        EntryReason.READ_ONLY_SCOPE,
    )
    system = next(d for d in documents if d.location.path == fx.system_file)
    assert not system.writable
    for document in documents:
        assert SECRET not in repr(document)
        assert all(SECRET not in e.model_dump_json() for e in document.entries)


def test_precedence_system_project_user_defaults(tmp_path: Path) -> None:
    fx = gemini_fixture(
        tmp_path,
        user_servers={"a": _server("u"), "b": _server("u"), "c": _server("u")},
        project_servers={"a": _server("p"), "b": _server("p")},
        system_servers={"a": _server("s")},
    )
    defaults = fx.system_file.parent / "system-defaults.json"
    defaults.write_text(gemini_settings_text({"a": _server("d"), "d": _server("d")}), "utf-8")
    documents = _read_all(fx.env, fx.project)

    assert _entry(documents, fx.system_file, "a").effective
    assert not _entry(documents, fx.project_file, "a").effective
    assert not _entry(documents, fx.user_file, "a").effective
    assert not _entry(documents, defaults, "a").effective
    assert _entry(documents, fx.project_file, "b").effective
    user_b = _entry(documents, fx.user_file, "b")
    assert (user_b.effective, user_b.reason) == (False, EntryReason.SHADOWED)
    assert _entry(documents, fx.user_file, "c").effective
    assert _entry(documents, defaults, "d").effective


def test_defaults_path_from_env_ranks_lowest(tmp_path: Path) -> None:
    fx = gemini_fixture(tmp_path, user_servers={"a": _server("u")})
    defaults = tmp_path / "elsewhere" / "custom.json"
    defaults.parent.mkdir()
    defaults.write_text(gemini_settings_text({"a": _server("d")}), "utf-8")
    env = {**fx.env, "GEMINI_CLI_SYSTEM_DEFAULTS_PATH": str(defaults)}
    documents = _read_all(env, None)
    assert _entry(documents, fx.user_file, "a").effective
    assert not _entry(documents, defaults, "a").effective


def test_comments_are_listed_but_never_written(tmp_path: Path) -> None:
    fx = gemini_fixture(tmp_path, user_servers={"u": _server("node", "u.js")}, comments=True)
    raw = fx.user_file.read_bytes()
    assert b"//" in raw
    (document,) = [d for d in _read_all(fx.env, None) if d.location.scope is Scope.USER]
    assert document.problem is EntryReason.NOT_ROUND_TRIPPABLE
    assert not document.writable
    (entry,) = document.entries
    assert (entry.state, entry.reason) == (
        EntryState.NOT_SUPPORTED,
        EntryReason.NOT_ROUND_TRIPPABLE,
    )
    assert fx.user_file.read_bytes() == raw


def test_block_comments_and_slashes_inside_strings(tmp_path: Path) -> None:
    fx = gemini_fixture(tmp_path)
    fx.user_file.parent.mkdir(parents=True)
    fx.user_file.write_bytes(
        b'/* header\n */ {\n  "mcpServers": {\n    "w": {"httpUrl": "https://a.test//x"},\n'
        b'    "s": {"command": "x", "args": ["/* not a comment */", "// nor this"]}\n  }\n}'
    )
    (document,) = [d for d in _read_all(fx.env, None) if d.location.scope is Scope.USER]
    assert document.problem is EntryReason.NOT_ROUND_TRIPPABLE
    w, s = document.entries
    assert w.transport is Transport.REMOTE
    assert s.args == ("/* not a comment */", "// nor this")


def test_slashes_inside_strings_without_comments_round_trip(tmp_path: Path) -> None:
    fx = gemini_fixture(tmp_path, user_servers={"s": {"command": "x", "args": ["// no"]}})
    (document,) = [d for d in _read_all(fx.env, None) if d.location.scope is Scope.USER]
    assert document.problem is None
    assert document.writable


@pytest.mark.parametrize(
    "raw",
    [
        b'// c\n{\n  "mcpServers": {"a": {}, "a": {}}\n}',
        b'{\n  /* unterminated\n  "mcpServers": {}\n}',
        b'{\n  "mcpServers": {},\n}',  # trailing comma: Gemini CLI does not accept it either
    ],
    ids=["dup-with-comments", "unterminated-block", "trailing-comma"],
)
def test_broken_jsonc_is_unparseable(tmp_path: Path, raw: bytes) -> None:
    fx = gemini_fixture(tmp_path)
    fx.user_file.parent.mkdir(parents=True)
    fx.user_file.write_bytes(raw)
    (document,) = [d for d in _read_all(fx.env, None) if d.location.scope is Scope.USER]
    assert document.problem is EntryReason.UNPARSEABLE
    assert document.entries == ()


def test_wrap_and_unwrap_are_not_implemented(tmp_path: Path) -> None:
    fx = gemini_fixture(tmp_path, user_servers={"u": _server("node")})
    adapter = GeminiAdapter()
    (document,) = _read_all(fx.env, None, adapter)
    with pytest.raises(NotImplementedError):
        adapter.wrap(document, document.entries[0], WrapSpec(proxy_command="p", server_id="u"))
    with pytest.raises(NotImplementedError):
        adapter.unwrap(document, None)  # type: ignore[arg-type]
