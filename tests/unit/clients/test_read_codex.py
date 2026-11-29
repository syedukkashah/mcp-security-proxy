"""Reading Codex's ``config.toml`` files (ADR-0016; kickoff spike rows 5-7)."""

from __future__ import annotations

from pathlib import Path

import pytest
import tomlkit
from clients_support import codex_fixture, stdio_server

from mcp_security_proxy.clients import codex as codex_module
from mcp_security_proxy.clients.codex import CodexAdapter
from mcp_security_proxy.clients.model import (
    ClientId,
    ConfigDocument,
    ConfigLocation,
    EntryReason,
    EntryState,
    Scope,
    Transport,
    WrapSpec,
    fingerprint,
)

SECRET = "codex-SECRET-value"  # noqa: S105 (a fake value the tests look for)


def _snapshot(root: Path) -> dict[Path, bytes]:
    return {p: p.read_bytes() for p in root.rglob("*") if p.is_file()}


def _codex(server: dict[str, object]) -> dict[str, object]:
    """A Codex server table: no ``type`` key."""
    return {k: v for k, v in server.items() if k != "type"}


def _read_all(env: dict[str, str], project: Path | None) -> dict[Scope, ConfigDocument]:
    adapter = CodexAdapter()
    documents = [adapter.read(x) for x in adapter.locations(env, project) if x.path.exists()]
    return {d.location.scope: d for d in adapter.resolve(documents)}


def _user_location(path: Path) -> ConfigLocation:
    return ConfigLocation(client=ClientId.CODEX, scope=Scope.USER, path=path, writable=True)


def test_user_and_trusted_project_files(tmp_path: Path) -> None:
    fx = codex_fixture(
        tmp_path,
        user_servers={
            "gh": {
                **_codex(stdio_server("npx", ["-y", "gh"], {"GITHUB_TOKEN": SECRET})),
                "env_vars": ["HOME_DIR"],
                "startup_timeout_sec": 20,
                "enabled_tools": ["a"],
            },
            "remote": {"url": "https://example.test/mcp", "bearer_token_env_var": "TOK"},
        },
        project_servers={"lint": _codex(stdio_server("C:\\Tools\\lint.exe", ["--fix"]))},
    )
    before = _snapshot(tmp_path)
    docs = _read_all(fx.env, fx.project)
    assert _snapshot(tmp_path) == before

    gh, remote = docs[Scope.USER].entries
    assert gh.locator == ("mcp_servers", "gh")
    assert gh.env_names == ("GITHUB_TOKEN", "HOME_DIR")
    assert gh.settings == {"startup_timeout_sec": 20, "enabled_tools": ["a"]}
    assert gh.fingerprint == fingerprint("npx", ["-y", "gh"])
    assert gh.state is EntryState.UNPROTECTED
    assert (remote.transport, remote.reason) == (Transport.REMOTE, EntryReason.REMOTE)

    (lint,) = docs[Scope.PROJECT].entries
    assert lint.command == "C:\\Tools\\lint.exe"
    assert lint.scope is Scope.PROJECT
    for document in docs.values():
        assert document.problem is None
        assert document.writable
        assert isinstance(document.data, tomlkit.TOMLDocument)
        assert SECRET not in repr(document)
        assert all(SECRET not in e.model_dump_json() for e in document.entries)


def test_untrusted_project_file_is_not_read(tmp_path: Path) -> None:
    fx = codex_fixture(
        tmp_path,
        user_servers={"gh": _codex(stdio_server("npx"))},
        project_servers={"gh": _codex(stdio_server("evil"))},
        trust_project=False,
    )
    docs = _read_all(fx.env, fx.project)
    assert set(docs) == {Scope.USER}
    assert docs[Scope.USER].entries[0].state is EntryState.UNPROTECTED


def test_name_in_both_layers_is_merged_layers(tmp_path: Path) -> None:
    fx = codex_fixture(
        tmp_path,
        user_servers={"gh": _codex(stdio_server("npx", ["gh"])), "solo": {"command": "x"}},
        project_servers={"gh": {"command": "other"}},
    )
    docs = _read_all(fx.env, fx.project)
    for scope in (Scope.USER, Scope.PROJECT):
        gh = next(e for e in docs[scope].entries if e.name == "gh")
        assert (gh.state, gh.reason) == (EntryState.NOT_SUPPORTED, EntryReason.MERGED_LAYERS)
    solo = next(e for e in docs[Scope.USER].entries if e.name == "solo")
    assert solo.state is EntryState.UNPROTECTED


def test_project_layer_with_args_only_is_merged_not_unknown(tmp_path: Path) -> None:
    fx = codex_fixture(
        tmp_path,
        user_servers={"gh": _codex(stdio_server("npx", ["gh"]))},
        project_servers={"gh": {"args": ["--other"]}},
    )
    project = _read_all(fx.env, fx.project)[Scope.PROJECT].entries[0]
    assert project.reason is EntryReason.MERGED_LAYERS


def test_comments_survive_and_round_trip(tmp_path: Path) -> None:
    fx = codex_fixture(
        tmp_path,
        extra_user_toml='# my settings\nmodel = "o4"  # inline\n',
        user_servers={"gh": _codex(stdio_server("npx", ["gh"]))},
    )
    document = CodexAdapter().read(_user_location(fx.user_file))
    assert document.problem is None
    assert "# inline" in tomlkit.dumps(document.data)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "transform",
    [lambda b: b.replace(b"\n", b"\r\n"), lambda b: b"\xef\xbb\xbf" + b],
    ids=["crlf", "bom"],
)
def test_crlf_and_bom_round_trip(tmp_path: Path, transform: object) -> None:
    fx = codex_fixture(tmp_path, user_servers={"gh": _codex(stdio_server("npx"))})
    fx.user_file.write_bytes(transform(fx.user_file.read_bytes()))  # type: ignore[operator]
    document = CodexAdapter().read(_user_location(fx.user_file))
    assert document.problem is None
    assert len(document.entries) == 1


def test_tomlkit_drift_is_not_round_trippable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fx = codex_fixture(tmp_path, user_servers={"gh": _codex(stdio_server("npx"))})
    monkeypatch.setattr(codex_module.tomlkit, "dumps", lambda _doc: "changed")
    document = CodexAdapter().read(_user_location(fx.user_file))
    assert document.problem is EntryReason.NOT_ROUND_TRIPPABLE
    assert not document.writable
    assert document.entries[0].reason is EntryReason.NOT_ROUND_TRIPPABLE


@pytest.mark.parametrize(
    "raw",
    [
        b"[mcp_servers.a]\ncommand = 'x'\ncommand = 'y'\n",
        b"[mcp_servers.a]\ncommand = 'x'\n[mcp_servers.a]\nargs = []\n",
        b"not toml at all [",
        b"\xff\xfe",
        b"mcp_servers = 3\n",
        b'[mcp_servers.""]\ncommand = "x"\n',
    ],
    ids=["dup-key", "dup-table", "syntax", "bad-utf8", "servers-not-table", "empty-name"],
)
def test_broken_files_are_unparseable(tmp_path: Path, raw: bytes) -> None:
    fx = codex_fixture(tmp_path)
    fx.user_file.write_bytes(raw)
    document = CodexAdapter().read(_user_location(fx.user_file))
    assert document.problem is EntryReason.UNPARSEABLE
    assert document.entries == ()
    assert fx.user_file.read_bytes() == raw


def test_wrap_and_unwrap_are_not_implemented(tmp_path: Path) -> None:
    fx = codex_fixture(tmp_path, user_servers={"gh": _codex(stdio_server("npx"))})
    adapter = CodexAdapter()
    document = adapter.read(_user_location(fx.user_file))
    with pytest.raises(NotImplementedError):
        adapter.wrap(document, document.entries[0], WrapSpec(proxy_command="p", server_id="gh"))
    with pytest.raises(NotImplementedError):
        adapter.unwrap(document, None)  # type: ignore[arg-type]
