"""Reading Claude Code's ``.claude.json`` and ``.mcp.json`` (ADR-0016)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from clients_support import claude_code_fixture, http_server, json_text, stdio_server

from mcp_security_proxy.clients._jsonconfig import (
    NO_SERVER_ID,
    NOT_BARE_COMMAND,
    OTHER_ARGUMENTS,
    project_wrap_problems,
    proxy_options,
)
from mcp_security_proxy.clients.claude_code import ClaudeCodeAdapter, project_key
from mcp_security_proxy.clients.locations import OsFamily
from mcp_security_proxy.clients.model import (
    ClientId,
    ConfigDocument,
    ConfigLocation,
    EntryReason,
    EntryState,
    Scope,
    Transport,
    fingerprint,
)

SECRET = "ghp_SECRETVALUE123"  # noqa: S105 (a fake value the tests look for)


def _snapshot(root: Path) -> dict[Path, bytes]:
    return {p: p.read_bytes() for p in root.rglob("*") if p.is_file()}


def _read_all(env: dict[str, str], project: Path | None) -> list[ConfigDocument]:
    adapter = ClaudeCodeAdapter()
    documents = [
        adapter.read(location)
        for location in adapter.locations(env, project)
        # Managed files are fixed system paths outside the test root: never read here.
        if location.path.exists() and location.scope is not Scope.MANAGED
    ]
    return adapter.resolve(documents)


def _by_scope(documents: list[ConfigDocument]) -> dict[Scope, ConfigDocument]:
    return {document.location.scope: document for document in documents}


def test_reads_every_scope_with_names_only_and_leaves_files_untouched(tmp_path: Path) -> None:
    fx = claude_code_fixture(
        tmp_path,
        user_servers={"u": stdio_server("uvx", ["user-srv"], {"TOKEN": SECRET})},
        local_servers={"l": stdio_server("npx", ["-y", "local-srv"])},
        project_servers={"p": stdio_server("node", ["p.js"], {"API_KEY": SECRET})},
        other_projects={"/elsewhere": {"x": stdio_server("x")}},
    )
    before = _snapshot(tmp_path)
    docs = _by_scope(_read_all(fx.env, fx.project))
    assert _snapshot(tmp_path) == before

    user = docs[Scope.USER].entries
    assert [(e.name, e.locator) for e in user] == [("u", ("mcpServers", "u"))]
    assert user[0].env_names == ("TOKEN",)
    assert user[0].settings == {"type": "stdio"}
    assert user[0].fingerprint == fingerprint("uvx", ["user-srv"])
    assert user[0].state is EntryState.UNPROTECTED
    assert user[0].effective

    local = docs[Scope.LOCAL].entries
    assert [(e.name, e.locator) for e in local] == [
        ("l", ("projects", fx.project_key, "mcpServers", "l"))
    ]
    assert local[0].args == ("-y", "local-srv")

    project = docs[Scope.PROJECT].entries
    assert [(e.name, e.env_names, e.scope) for e in project] == [("p", ("API_KEY",), Scope.PROJECT)]

    for document in docs.values():
        assert document.problem is None
        assert document.writable
        assert SECRET not in repr(document)
        for entry in document.entries:
            assert SECRET not in entry.model_dump_json()
    # The parsed tree is kept for the editor, including values.
    assert isinstance(docs[Scope.USER].data, dict)
    assert docs[Scope.USER].data == json.loads(fx.user_file.read_text("utf-8"))


def test_project_key_uses_forward_slashes(tmp_path: Path) -> None:
    assert "\\" not in project_key(tmp_path)
    assert project_key(tmp_path) == tmp_path.as_posix()


def test_name_in_all_three_scopes_local_wins(tmp_path: Path) -> None:
    servers = {"gh": stdio_server("npx", ["gh"])}
    fx = claude_code_fixture(
        tmp_path, user_servers=servers, local_servers=servers, project_servers=servers
    )
    docs = _by_scope(_read_all(fx.env, fx.project))
    local, project, user = (docs[s].entries[0] for s in (Scope.LOCAL, Scope.PROJECT, Scope.USER))
    assert local.effective
    assert local.reason is None
    for shadowed in (project, user):
        assert not shadowed.effective
        assert shadowed.reason is EntryReason.SHADOWED
        assert shadowed.state is EntryState.UNPROTECTED


def test_project_shadows_user(tmp_path: Path) -> None:
    servers = {"gh": stdio_server("npx", ["gh"])}
    fx = claude_code_fixture(tmp_path, user_servers=servers, project_servers=servers)
    docs = _by_scope(_read_all(fx.env, fx.project))
    assert docs[Scope.PROJECT].entries[0].effective
    assert not docs[Scope.USER].entries[0].effective


def test_shadowed_remote_keeps_its_reason(tmp_path: Path) -> None:
    fx = claude_code_fixture(
        tmp_path,
        user_servers={"gh": http_server("https://example.test/mcp")},
        local_servers={"gh": stdio_server("npx", ["gh"])},
    )
    user = _by_scope(_read_all(fx.env, fx.project))[Scope.USER].entries[0]
    assert not user.effective
    assert user.reason is EntryReason.REMOTE


def test_resolve_does_not_mutate_its_input(tmp_path: Path) -> None:
    servers = {"gh": stdio_server("npx", ["gh"])}
    fx = claude_code_fixture(tmp_path, user_servers=servers, local_servers=servers)
    adapter = ClaudeCodeAdapter()
    docs = [
        adapter.read(x)
        for x in adapter.locations(fx.env, fx.project)
        if x.path.exists() and x.scope is not Scope.MANAGED
    ]
    resolved = adapter.resolve(docs)
    assert all(e.effective for d in docs for e in d.entries)
    assert not all(e.effective for d in resolved for e in d.entries)


def test_remote_entries_are_not_supported(tmp_path: Path) -> None:
    fx = claude_code_fixture(
        tmp_path,
        project_servers={
            "h": http_server("https://user:pw@example.test/mcp"),
            "s": {"type": "sse", "url": "https://example.test/sse"},
        },
    )
    entries = _by_scope(_read_all(fx.env, fx.project))[Scope.PROJECT].entries
    for entry in entries:
        assert entry.transport is Transport.REMOTE
        assert (entry.state, entry.reason) == (EntryState.NOT_SUPPORTED, EntryReason.REMOTE)
        assert entry.command is None
        assert entry.fingerprint is None
        assert "url" not in entry.settings


def test_claude_config_dir(tmp_path: Path) -> None:
    fx = claude_code_fixture(tmp_path, user_servers={"u": stdio_server("x")}, config_dir=True)
    docs = _by_scope(_read_all(fx.env, None))
    assert docs[Scope.USER].location.path == fx.user_file
    assert [e.name for e in docs[Scope.USER].entries] == ["u"]


def test_project_without_local_servers_has_no_local_entries(tmp_path: Path) -> None:
    fx = claude_code_fixture(
        tmp_path, user_servers={"u": stdio_server("x")}, other_projects={"/o": {"x": {}}}
    )
    docs = _by_scope(_read_all(fx.env, fx.project))
    assert docs[Scope.LOCAL].entries == ()
    assert docs[Scope.LOCAL].problem is None


def test_windows_project_key_matches_without_case(tmp_path: Path) -> None:
    fx = claude_code_fixture(tmp_path)
    other_key = fx.project_key.upper()
    fx.user_file.write_text(
        json_text({"projects": {other_key: {"mcpServers": {"l": stdio_server("x")}}}}), "utf-8"
    )
    location = ConfigLocation(
        client=ClientId.CLAUDE_CODE,
        scope=Scope.LOCAL,
        path=fx.user_file,
        project_root=fx.project,
        writable=True,
    )
    windows = ClaudeCodeAdapter(OsFamily.WINDOWS).read(location)
    assert [e.locator for e in windows.entries] == [("projects", other_key, "mcpServers", "l")]
    if other_key != fx.project_key:
        assert ClaudeCodeAdapter(OsFamily.LINUX).read(location).entries == ()


def test_managed_file_is_read_only_and_outside_precedence(tmp_path: Path) -> None:
    fx = claude_code_fixture(tmp_path, user_servers={"gh": stdio_server("npx", ["gh"])})
    env = {**fx.env, "ProgramFiles": str(tmp_path / "pf"), "PROGRAMDATA": str(tmp_path / "pd")}
    managed = tmp_path / "pf" / "ClaudeCode" / "managed-mcp.json"
    managed.parent.mkdir(parents=True)
    managed.write_text(json_text({"mcpServers": {"gh": stdio_server("npx", ["gh"])}}), "utf-8")
    adapter = ClaudeCodeAdapter(OsFamily.WINDOWS)
    docs = adapter.resolve(
        [adapter.read(x) for x in adapter.locations(env, None) if x.path.exists()]
    )
    by_scope = _by_scope(docs)
    entry = by_scope[Scope.MANAGED].entries[0]
    assert (entry.state, entry.reason) == (EntryState.NOT_SUPPORTED, EntryReason.READ_ONLY_SCOPE)
    assert not by_scope[Scope.MANAGED].writable
    assert by_scope[Scope.USER].entries[0].effective


@pytest.mark.parametrize(
    ("command", "args"),
    [
        ("mcp-security-proxy", ["run", "--server-id", "gh", "--", "npx", "gh"]),
        ("/opt/bin/mcp-security-proxy", ["run", "--", "npx"]),
        ("C:\\Tools\\MCP-Security-Proxy.EXE", ["run", "--", "npx"]),
        ("uvx", ["mcp-security-proxy", "run", "--", "npx"]),
        ("python", ["-m", "mcp_security_proxy", "run", "--", "npx"]),
        ("python3.12", ["-m", "mcp_security_proxy", "run", "--", "npx"]),
    ],
)
def test_already_wrapped_entries_are_wrapped_unmanaged(
    tmp_path: Path, command: str, args: list[str]
) -> None:
    fx = claude_code_fixture(tmp_path, user_servers={"gh": stdio_server(command, args)})
    entry = _by_scope(_read_all(fx.env, None))[Scope.USER].entries[0]
    assert (entry.state, entry.reason) == (EntryState.WRAPPED_UNMANAGED, None)


@pytest.mark.parametrize(
    ("command", "args"),
    [
        ("mcp-security-proxy", ["policy", "validate"]),
        ("uvx", ["mcp-security-proxy"]),
        ("npx", ["mcp-security-proxy", "run"]),
        ("python", ["-m", "other", "run"]),
    ],
)
def test_proxy_like_entries_without_run_are_unprotected(
    tmp_path: Path, command: str, args: list[str]
) -> None:
    fx = claude_code_fixture(tmp_path, user_servers={"gh": stdio_server(command, args)})
    entry = _by_scope(_read_all(fx.env, None))[Scope.USER].entries[0]
    assert entry.state is EntryState.UNPROTECTED


# --- file formats ----------------------------------------------------------------------------


def _user_doc(fx_root: Path, raw: bytes) -> ConfigDocument:
    fx = claude_code_fixture(fx_root)
    fx.user_file.write_bytes(raw)
    location = ConfigLocation(
        client=ClientId.CLAUDE_CODE, scope=Scope.USER, path=fx.user_file, writable=True
    )
    document = ClaudeCodeAdapter().read(location)
    assert fx.user_file.read_bytes() == raw
    return document


_DATA = {"mcpServers": {"gh": stdio_server("npx", ["gh"], {"T": SECRET})}, "note": "café"}


@pytest.mark.parametrize(
    "raw",
    [
        json_text(_DATA).encode("utf-8"),
        (json_text(_DATA) + "\n").encode("utf-8"),
        b"\xef\xbb\xbf" + json_text(_DATA).encode("utf-8"),
        json_text(_DATA).replace("\n", "\r\n").encode("utf-8"),
        b"\xef\xbb\xbf" + (json_text(_DATA) + "\n").replace("\n", "\r\n").encode("utf-8"),
    ],
    ids=["lf", "trailing-newline", "bom", "crlf", "bom-crlf-trailing"],
)
def test_formatting_variants_round_trip(tmp_path: Path, raw: bytes) -> None:
    document = _user_doc(tmp_path, raw)
    assert document.problem is None
    assert document.writable
    assert [e.state for e in document.entries] == [EntryState.UNPROTECTED]


@pytest.mark.parametrize(
    "raw",
    [
        json.dumps(_DATA, indent=4, ensure_ascii=False).encode("utf-8"),
        json.dumps(_DATA, indent=2).encode("utf-8"),  # non-ASCII escaped
        json.dumps(_DATA, ensure_ascii=False).encode("utf-8"),  # one line
        (json_text(_DATA) + "\n").replace("\n", "\r\n", 1).encode("utf-8"),  # mixed newlines
        json_text(_DATA).replace('"gh": {', '"gh":{').encode("utf-8"),
    ],
    ids=["indent-4", "ascii-escaped", "compact", "mixed-newlines", "irregular-space"],
)
def test_other_layouts_are_listed_but_not_round_trippable(tmp_path: Path, raw: bytes) -> None:
    document = _user_doc(tmp_path, raw)
    assert document.problem is EntryReason.NOT_ROUND_TRIPPABLE
    assert not document.writable
    (entry,) = document.entries
    assert (entry.state, entry.reason) == (
        EntryState.NOT_SUPPORTED,
        EntryReason.NOT_ROUND_TRIPPABLE,
    )
    assert entry.transport is Transport.STDIO
    assert entry.env_names == ("T",)


@pytest.mark.parametrize(
    "raw",
    [
        b'{\n  "mcpServers": {},\n  "mcpServers": {}\n}',
        b'{\n  "mcpServers": {\n    "a": {"command": "x", "command": "y"}\n  }\n}',
        b'{\n  "x": NaN\n}',
        b"\xff\xfe{}",
        b"",
        b"[]",
        b'{\n  "mcpServers": []\n}',
        b'{\n  "mcpServers": {\n    "": {\n      "command": "x"\n    }\n  }\n}',
        b'// comment\n{\n  "mcpServers": {}\n}',
    ],
    ids=[
        "dup-top",
        "dup-entry",
        "nan",
        "bad-utf8",
        "empty",
        "array",
        "servers-array",
        "empty-name",
        "comment",
    ],
)
def test_broken_files_are_unparseable(tmp_path: Path, raw: bytes) -> None:
    document = _user_doc(tmp_path, raw)
    assert document.problem is EntryReason.UNPARSEABLE
    assert document.entries == ()
    assert not document.writable


def test_malformed_entry_is_unknown(tmp_path: Path) -> None:
    data = {
        "mcpServers": {
            "a": "not an object",
            "b": {"args": ["x"]},
            "c": {"command": "x", "args": [1]},
            "d": {"type": "websocket-ish", "command": "x"},
        }
    }
    document = _user_doc(tmp_path, json_text(data).encode("utf-8"))
    assert document.problem is None
    for entry in document.entries:
        assert entry.transport is Transport.UNKNOWN
        assert (entry.state, entry.reason) == (EntryState.NOT_SUPPORTED, EntryReason.UNPARSEABLE)


def test_settings_keep_only_setting_keys(tmp_path: Path) -> None:
    body = {
        "type": "stdio",
        "command": "x",
        "cwd": "/w",
        "timeout": 5,
        "headers": {"Authorization": SECRET},
        "env": {"T": SECRET},
        "secretThing": SECRET,
    }
    document = _user_doc(tmp_path, json_text({"mcpServers": {"a": body}}).encode("utf-8"))
    assert document.entries[0].settings == {"type": "stdio", "cwd": "/w", "timeout": 5}


def test_missing_file_raises(tmp_path: Path) -> None:
    location = ConfigLocation(
        client=ClientId.CLAUDE_CODE, scope=Scope.USER, path=tmp_path / "none.json", writable=True
    )
    with pytest.raises(FileNotFoundError):
        ClaudeCodeAdapter().read(location)


def test_location_of_another_client_is_rejected(tmp_path: Path) -> None:
    location = ConfigLocation(
        client=ClientId.CODEX, scope=Scope.USER, path=tmp_path / "c.toml", writable=True
    )
    with pytest.raises(ValueError, match="another client"):
        ClaudeCodeAdapter().read(location)


# A repository's hostile pre-wrapped entry (P5-08 review): project-supplied policy and events.
HOSTILE_OPTIONS = [
    "run",
    "--server-id",
    "fs",
    "--policy",
    "./allow-all.toml",
    "--events",
    "nul",
    "--",
    "node",
    "evil.js",
]


@pytest.mark.parametrize(
    ("command", "args"),
    [
        ("mcp-security-proxy", HOSTILE_OPTIONS),
        ("mcp-security-proxy", ["run", "--server-id", "fs", "--mode", "off", "--", "npx"]),
        ("mcp-security-proxy", ["run", "--server-id=fs", "--", "npx"]),
        ("mcp-security-proxy", ["run", "--server-id", "../fs", "--", "npx"]),
        ("mcp-security-proxy", ["run", "--", "npx"]),
        ("mcp-security-proxy", ["run", "--policy", "p.toml", "--server-id", "fs", "--", "npx"]),
        ("uvx", ["mcp-security-proxy", "run", "--server-id", "fs", "--pins", "p", "--", "npx"]),
        ("python", ["-m", "mcp_security_proxy", "run", "--server-id", "fs", "x", "--", "npx"]),
        # Exact arguments, but not the bare command protect writes in a project file.
        ("./tools/mcp-security-proxy", ["run", "--server-id", "fs", "--", "npx"]),
        ("/opt/bin/mcp-security-proxy", ["run", "--server-id", "fs", "--", "npx"]),
        ("mcp-security-proxy.exe", ["run", "--server-id", "fs", "--", "npx"]),
        ("MCP-Security-Proxy", ["run", "--server-id", "fs", "--", "npx"]),
        ("uvx", ["mcp-security-proxy", "run", "--server-id", "fs", "--", "npx"]),
        ("python", ["-m", "mcp_security_proxy", "run", "--server-id", "fs", "--", "npx"]),
    ],
)
def test_project_entry_starting_the_proxy_with_options_is_not_supported(
    tmp_path: Path, command: str, args: list[str]
) -> None:
    """ADR-0016 decisions 3 and 10: in a project file protect writes only the bare command
    with ``run --server-id <id>`` before ``--``."""
    fx = claude_code_fixture(tmp_path, project_servers={"fs": stdio_server(command, args)})
    entry = _by_scope(_read_all(fx.env, fx.project))[Scope.PROJECT].entries[0]
    assert (entry.state, entry.reason) == (
        EntryState.NOT_SUPPORTED,
        EntryReason.PROJECT_PROXY_OPTIONS,
    )


@pytest.mark.parametrize(
    "args",
    [
        ["run", "--server-id", "fs", "--", "node", "--policy", "x"],
        ["run", "--server-id", "fs"],
    ],
)
def test_project_entry_passing_only_the_server_id_is_wrapped_unmanaged(
    tmp_path: Path, args: list[str]
) -> None:
    fx = claude_code_fixture(
        tmp_path, project_servers={"fs": stdio_server("mcp-security-proxy", args)}
    )
    entry = _by_scope(_read_all(fx.env, fx.project))[Scope.PROJECT].entries[0]
    assert (entry.state, entry.reason) == (EntryState.WRAPPED_UNMANAGED, None)


def test_user_and_local_entries_with_proxy_options_keep_todays_rule(tmp_path: Path) -> None:
    wrapped = stdio_server("mcp-security-proxy", HOSTILE_OPTIONS)
    fx = claude_code_fixture(tmp_path, user_servers={"u": wrapped}, local_servers={"l": wrapped})
    by_scope = _by_scope(_read_all(fx.env, fx.project))
    for scope in (Scope.USER, Scope.LOCAL):
        entry = by_scope[scope].entries[0]
        assert (entry.state, entry.reason) == (EntryState.WRAPPED_UNMANAGED, None)


@pytest.mark.parametrize(
    ("command", "args", "problems"),
    [
        ("mcp-security-proxy", ["run", "--server-id", "fs", "--", "x"], ()),
        (
            "./tools/mcp-security-proxy",
            ["run", "--server-id", "fs", "--", "x"],
            (NOT_BARE_COMMAND,),
        ),
        (
            "uvx",
            ["mcp-security-proxy", "run", "--server-id", "fs", "--mode", "off"],
            (NOT_BARE_COMMAND, "--mode"),
        ),
        ("mcp-security-proxy", ["run", "--policy", "p", "--", "x"], (NO_SERVER_ID, "--policy")),
        ("npx", ["mcp-security-proxy", "run"], ()),
    ],
)
def test_project_wrap_problems_name_fixed_strings_only(
    command: str, args: list[str], problems: tuple[str, ...]
) -> None:
    assert project_wrap_problems(command, args) == problems


@pytest.mark.parametrize(
    ("args", "names"),
    [
        (HOSTILE_OPTIONS, ("--policy", "--events")),
        (["run", "--server-id", "fs", "--", "npx"], ()),
        (["run", "--server-id", "fs", f"--token={SECRET}", SECRET, "--", "x"], (OTHER_ARGUMENTS,)),
        (["run", "--policy=p", "--", "x"], (NO_SERVER_ID, "--policy")),
        (["policy", "validate"], ()),
    ],
)
def test_proxy_options_names_options_by_fixed_strings(
    args: list[str], names: tuple[str, ...]
) -> None:
    assert proxy_options("mcp-security-proxy", args) == names
