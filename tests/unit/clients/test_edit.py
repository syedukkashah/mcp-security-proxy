"""Pure wrap rules: path rule, server IDs, already-wrapped detection, entry digests (ADR-0016)."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest
import tomlkit
from hypothesis import given
from hypothesis import strategies as st

from mcp_security_proxy.clients.edit import (
    CLIENT_SUFFIXES,
    PROXY_NAME,
    WrapRefused,
    check_spec,
    current_entry_digest,
    derive_server_id,
    entry_body,
    is_already_wrapped,
    sanitise_server_id,
    set_command_args,
)
from mcp_security_proxy.clients.locations import OsFamily
from mcp_security_proxy.clients.model import (
    ClientId,
    ConfigDocument,
    ConfigLocation,
    EntryState,
    Scope,
    ServerEntry,
    Transport,
    WrapSpec,
    entry_digest,
    fingerprint,
    sha256_hex,
)
from mcp_security_proxy.core.identifiers import SERVER_ID_PATTERN

FP_A = fingerprint("npx", ["a"])
FP_B = fingerprint("npx", ["b"])
FP_C = fingerprint("npx", ["c"])

# --- the path rule -------------------------------------------------------------------------------


def _policy(tmp_path: Path) -> Path:
    return tmp_path / "pol icy" / "policy.toml"


@pytest.mark.parametrize(
    ("os_family", "proxy"),
    [
        (OsFamily.WINDOWS, r"C:\Program Files\x\mcp-security-proxy.exe"),
        (OsFamily.WINDOWS, r"\\server\share\mcp-security-proxy.EXE"),
        (OsFamily.LINUX, "/home/u/.local/bin/mcp-security-proxy"),
        (OsFamily.MACOS, "/Users/a b/bin/mcp-security-proxy"),
    ],
)
@pytest.mark.parametrize("scope", [Scope.USER, Scope.LOCAL])
def test_user_and_local_accept_absolute_paths(
    tmp_path: Path, os_family: OsFamily, proxy: str, scope: Scope
) -> None:
    check_spec(
        scope, WrapSpec(proxy_command=proxy, server_id="a", policy=_policy(tmp_path)), os_family
    )


@pytest.mark.parametrize(
    ("os_family", "proxy", "message"),
    [
        (OsFamily.WINDOWS, "/usr/bin/mcp-security-proxy", "absolute path"),
        (OsFamily.WINDOWS, r"bin\mcp-security-proxy.exe", "absolute path"),
        (OsFamily.LINUX, r"C:\x\mcp-security-proxy.exe", "absolute path"),
        (OsFamily.LINUX, PROXY_NAME, "absolute path"),
        (OsFamily.LINUX, "/usr/bin/uvx", "itself"),
        (OsFamily.LINUX, "/usr/bin/python3", "itself"),
        (OsFamily.LINUX, "/usr/bin/mcp-security-proxy-old", "itself"),
    ],
)
def test_user_scope_refusals(tmp_path: Path, os_family: OsFamily, proxy: str, message: str) -> None:
    spec = WrapSpec(proxy_command=proxy, server_id="a", policy=_policy(tmp_path))
    with pytest.raises(WrapRefused, match=message):
        check_spec(Scope.USER, spec, os_family)


def test_user_scope_needs_a_policy() -> None:
    spec = WrapSpec(proxy_command="/usr/bin/mcp-security-proxy", server_id="a")
    with pytest.raises(WrapRefused, match="--policy"):
        check_spec(Scope.USER, spec, OsFamily.LINUX)


def test_project_scope_rules(tmp_path: Path) -> None:
    check_spec(Scope.PROJECT, WrapSpec(proxy_command=PROXY_NAME, server_id="a"), OsFamily.LINUX)
    for proxy in ("/usr/bin/mcp-security-proxy", "mcp-security-proxy.exe"):
        with pytest.raises(WrapRefused, match="bare name"):
            check_spec(Scope.PROJECT, WrapSpec(proxy_command=proxy, server_id="a"), OsFamily.LINUX)
    spec = WrapSpec(proxy_command=PROXY_NAME, server_id="a", policy=_policy(tmp_path))
    with pytest.raises(WrapRefused, match="--policy"):
        check_spec(Scope.PROJECT, spec, OsFamily.LINUX)


@pytest.mark.parametrize("scope", [Scope.SYSTEM, Scope.MANAGED, Scope.PLUGIN])
def test_read_only_scopes_are_refused(tmp_path: Path, scope: Scope) -> None:
    spec = WrapSpec(
        proxy_command="/bin/mcp-security-proxy", server_id="a", policy=_policy(tmp_path)
    )
    with pytest.raises(WrapRefused, match="never written"):
        check_spec(scope, spec, OsFamily.LINUX)


# --- server IDs ----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("github", "github"),
        ("my.server_v2-x", "my.server_v2-x"),
        ("my server", "my-server"),
        ("--weird", "weird"),
        ("_x", "x"),
        ("ünï", "n-"),
        ("日本", "server"),
        ("...", "server"),
        ("a" * 80, "a" * 64),
        ("@scope/pkg", "scope-pkg"),
    ],
)
def test_sanitise(name: str, expected: str) -> None:
    assert sanitise_server_id(name) == expected


@given(st.text(min_size=1, max_size=120))
def test_sanitised_ids_are_always_valid(name: str) -> None:
    assert SERVER_ID_PATTERN.fullmatch(sanitise_server_id(name))


def test_valid_name_is_used_as_is() -> None:
    assert derive_server_id("github", FP_A, ClientId.CODEX, {}) == "github"


def test_same_fingerprint_reuses_the_id() -> None:
    assert derive_server_id("github", FP_A, ClientId.GEMINI, {"github": FP_A}) == "github"


@pytest.mark.parametrize("client", list(ClientId))
def test_other_fingerprint_gets_the_client_suffix(client: ClientId) -> None:
    derived = derive_server_id("github", FP_B, client, {"github": FP_A})
    assert derived == f"github-{CLIENT_SUFFIXES[client]}"


def test_cross_client_collisions() -> None:
    taken: dict[str, str] = {}
    plan = [
        ("github", FP_A, ClientId.CLAUDE_CODE),
        ("github", FP_A, ClientId.CODEX),  # same upstream in another client: same ID
        ("github", FP_B, ClientId.CODEX),
        ("github", FP_C, ClientId.CODEX),
        ("github", FP_B, ClientId.GEMINI),  # FP_B already has an ID, but not under this name
        ("github", FP_C, ClientId.CLAUDE_DESKTOP),
    ]
    derived = []
    for name, fp, client in plan:
        server_id = derive_server_id(name, fp, client, taken)
        taken[server_id] = fp
        derived.append(server_id)
    assert derived == [
        "github",
        "github",
        "github-codex",
        "github-codex-2",
        "github-gemini",
        "github-claude-desktop",
    ]


def test_long_names_keep_room_for_suffixes() -> None:
    name = "s" * 64
    first = derive_server_id(name, FP_B, ClientId.CLAUDE_DESKTOP, {name: FP_A})
    assert first.endswith("-claude-desktop")
    assert len(first) == 64
    second = derive_server_id(name, FP_C, ClientId.CLAUDE_DESKTOP, {name: FP_A, first: FP_B})
    assert second.endswith("-2")
    assert len(second) == 64
    assert SERVER_ID_PATTERN.fullmatch(first)
    assert SERVER_ID_PATTERN.fullmatch(second)


_names = st.sampled_from(["gh", "gh-codex", "gh-codex-2", "my server", "_x", "a" * 70, "日本"])
_fps = st.sampled_from([FP_A, FP_B, FP_C, fingerprint("x", [])])
_clients = st.sampled_from(list(ClientId))


@given(st.lists(st.tuples(_names, _fps, _clients), max_size=30))
def test_ids_are_valid_and_unique_per_fingerprint(plan: list[tuple[str, str, ClientId]]) -> None:
    taken: dict[str, str] = {}
    for name, fp, client in plan:
        server_id = derive_server_id(name, fp, client, taken)
        assert SERVER_ID_PATTERN.fullmatch(server_id)
        # Never an ID that already names another upstream.
        assert taken.get(server_id, fp) == fp
        taken[server_id] = fp
        # Deriving again for the same entry is stable.
        assert derive_server_id(name, fp, client, taken) == server_id


# --- already wrapped -----------------------------------------------------------------------------


def _entry(command: str, args: tuple[str, ...]) -> ServerEntry:
    return ServerEntry(
        client=ClientId.CODEX,
        scope=Scope.USER,
        path=Path(__file__).resolve(),
        locator=("mcp_servers", "x"),
        name="x",
        transport=Transport.STDIO,
        command=command,
        args=args,
        state=EntryState.UNPROTECTED,
        fingerprint=fingerprint(command, args),
    )


@pytest.mark.parametrize(
    ("command", "args"),
    [
        ("mcp-security-proxy", ("run", "--", "x")),
        ("/usr/local/bin/mcp-security-proxy", ("run",)),
        (r"C:\Tools\MCP-Security-Proxy.EXE", ("run", "--server-id", "a")),
        ("uvx", ("mcp-security-proxy", "run")),
        ("python3.12", ("-m", "mcp_security_proxy", "run")),
        (r"C:\Python\python.exe", ("-m", "mcp_security_proxy", "run")),
    ],
)
def test_already_wrapped_forms(command: str, args: tuple[str, ...]) -> None:
    assert is_already_wrapped(_entry(command, args))


@pytest.mark.parametrize(
    ("command", "args"),
    [
        ("mcp-security-proxy", ("policy", "validate")),
        ("npx", ("mcp-security-proxy", "run")),
        ("uvx", ("other", "run")),
    ],
)
def test_not_wrapped(command: str, args: tuple[str, ...]) -> None:
    assert not is_already_wrapped(_entry(command, args))


# --- trees and digests ---------------------------------------------------------------------------


def _document(tmp_path: Path, raw: bytes, data: object) -> ConfigDocument:
    location = ConfigLocation(
        client=ClientId.CODEX, scope=Scope.USER, path=tmp_path / "c.toml", writable=True
    )
    return ConfigDocument(location, sha256_hex(raw), (), None, raw, data)


def test_current_entry_digest_for_json_and_missing(tmp_path: Path) -> None:
    body = {"command": "npx", "args": ["a"], "env": {"K": "v"}}
    document = _document(tmp_path, b"{}", {"mcpServers": {"gh": body}})
    assert entry_body(document, ("mcpServers", "gh")) == body
    assert current_entry_digest(document, ("mcpServers", "gh")) == entry_digest(body)
    assert current_entry_digest(document, ("mcpServers", "nope")) is None
    assert current_entry_digest(document, ("mcpServers", "gh", "command")) is None
    assert current_entry_digest(document, ("other", "gh")) is None


def test_current_entry_digest_for_toml_matches_plain_data(tmp_path: Path) -> None:
    text = (
        '[mcp_servers.gh]\ncommand = "npx" # c\nargs = [\n  "a",\n]\n'
        "since = 2026-11-29\n[mcp_servers.gh.env]\nK = 'v'\n"
    )
    document = _document(tmp_path, text.encode(), tomlkit.parse(text))
    body = entry_body(document, ("mcp_servers", "gh"))
    assert body == {"command": "npx", "args": ["a"], "since": "2026-11-29", "env": {"K": "v"}}
    assert current_entry_digest(document, ("mcp_servers", "gh")) == entry_digest(body)
    # The digest is the canonical JSON SHA-256 (keys sorted), as model.entry_digest defines.
    canonical = b'{"args":["a"],"command":"npx","env":{"K":"v"},"since":"2026-11-29"}'
    assert entry_digest(body) == hashlib.sha256(canonical).hexdigest()


def test_set_command_args_keeps_order_and_removes() -> None:
    body: dict[str, object] = {"type": "stdio", "command": "a", "env": {}, "cwd": "/"}
    set_command_args(body, "p", ["run"])
    assert list(body) == ["type", "command", "args", "env", "cwd"]
    set_command_args(body, "a", None, has_args=False)
    assert body == {"type": "stdio", "command": "a", "env": {}, "cwd": "/"}
    assert list(body) == ["type", "command", "env", "cwd"]
    set_command_args(body, None, None, has_command=False, has_args=False)
    assert body == {"type": "stdio", "env": {}, "cwd": "/"}
