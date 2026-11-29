"""Property tests for wrapping and unwrapping (Phase 5 plan 4.3, 4.5, 4.9; ADR-0016).

For generated commands and arguments (spaces, quotes, ``--``, unicode, Windows and POSIX paths),
wrapping an entry and unwrapping it again gives back the original entry and the original file
bytes, for every client's format (JSON and TOML) and every writable scope. Derived server IDs
are valid and unique per upstream fingerprint for generated names and upstreams.

Files are built with ``clients_support`` under ``tmp_path`` only.
"""

from __future__ import annotations

import itertools
import json
import tomllib
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

import pytest
from clients_support import (
    ServerSpec,
    claude_code_fixture,
    codex_fixture,
    gemini_fixture,
    json_text,
    stdio_server,
)
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from test_flow_support import desktop_family

from mcp_security_proxy.clients.claude_code import ClaudeCodeAdapter
from mcp_security_proxy.clients.claude_desktop import ClaudeDesktopAdapter
from mcp_security_proxy.clients.codex import CodexAdapter
from mcp_security_proxy.clients.edit import (
    PROXY_NAME,
    current_entry_digest,
    derive_server_id,
    entry_body,
)
from mcp_security_proxy.clients.gemini import GeminiAdapter
from mcp_security_proxy.clients.locations import OsFamily, claude_desktop_files, current_os_family
from mcp_security_proxy.clients.model import (
    ClientAdapter,
    ClientId,
    ConfigDocument,
    ProtectedRecord,
    Scope,
    WrapSpec,
    fingerprint,
)
from mcp_security_proxy.core.identifiers import SERVER_ID_PATTERN

# Printable text: no control characters (TOML forbids most of them raw) and no lone surrogates
# (not encodable as UTF-8). Spaces, quotes, backslashes and non-ASCII letters stay in.
_TEXT = st.text(alphabet=st.characters(blacklist_categories=("Cc", "Cs")), min_size=0, max_size=24)
_PATHS = st.sampled_from(
    [
        r"C:\Program Files\my tools\server.exe",
        r"C:\Users\Zoë\AppData\Roaming\npm\npx.cmd",
        r"\\host\share\dir with space\run.bat",
        "/opt/my tools/bin/server",
        "/home/zoë/.local/bin/mcp server",
        "./relative path/srv",
    ]
)
_TOKENS = st.sampled_from(
    ["--", "-y", "--flag=--", '"quoted"', "'single'", "a b", "日本語", "x\\y", "--opt", "=", ""]
)
_COMMANDS = st.one_of(_PATHS, _TEXT.filter(lambda s: s.strip() != ""), _TOKENS.filter(bool))
_ARGS = st.lists(st.one_of(_PATHS, _TOKENS, _TEXT), max_size=8)

PROPERTY_SETTINGS = settings(
    max_examples=20,
    deadline=None,
    # Each example writes into its own subdirectory of tmp_path (see ``_fresh``).
    suppress_health_check=[HealthCheck.function_scoped_fixture],
)

_counter = itertools.count()


def _fresh(tmp_path: Path) -> Path:
    root = tmp_path / f"ex{next(_counter)}"
    root.mkdir()
    return root


# A case writes a fixture holding ``servers`` under ``root`` and returns the file it wrote and
# the environment that points the client at it.
Writer = Callable[[Path, dict[str, ServerSpec]], tuple[Path, dict[str, str], Path]]


def _claude(scope: Scope) -> Writer:
    def write(root: Path, servers: dict[str, ServerSpec]) -> tuple[Path, dict[str, str], Path]:
        specs = {name: stdio_server(**spec) for name, spec in servers.items()}  # type: ignore[arg-type]
        key = {Scope.USER: "user_servers", Scope.LOCAL: "local_servers"}.get(
            scope, "project_servers"
        )
        fx = claude_code_fixture(root, extra_user_data={"numStartups": 3}, **{key: specs})  # type: ignore[arg-type]
        path = fx.project_file if scope is Scope.PROJECT else fx.user_file
        return path, fx.env, fx.project

    return write


def _desktop(root: Path, servers: dict[str, ServerSpec]) -> tuple[Path, dict[str, str], Path]:
    fx = claude_code_fixture(root)
    if desktop_family() is OsFamily.WINDOWS:
        path = root / "appdata" / "Claude" / "claude_desktop_config.json"
    else:
        path = root / "home" / "Library" / "Application Support" / "Claude"
        path = path / "claude_desktop_config.json"
    assert path in claude_desktop_files(fx.env, desktop_family())
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(json_text({"mcpServers": servers, "globalShortcut": "Ctrl+Space"}).encode())
    return path, fx.env, fx.project


def _codex(scope: Scope) -> Writer:
    def write(root: Path, servers: dict[str, ServerSpec]) -> tuple[Path, dict[str, str], Path]:
        if scope is Scope.PROJECT:
            fx = codex_fixture(root, project_servers=servers)
            return fx.project_file, fx.env, fx.project
        fx = codex_fixture(root, user_servers=servers, extra_user_toml='# kept\nmodel = "o3"')
        return fx.user_file, fx.env, fx.project

    return write


def _gemini(scope: Scope) -> Writer:
    def write(root: Path, servers: dict[str, ServerSpec]) -> tuple[Path, dict[str, str], Path]:
        specs = {name: stdio_server(**spec) for name, spec in servers.items()}  # type: ignore[arg-type]
        if scope is Scope.PROJECT:
            fx = gemini_fixture(root, project_servers=specs)
            return fx.project_file, fx.env, fx.project
        fx = gemini_fixture(root, user_servers=specs)
        return fx.user_file, fx.env, fx.project

    return write


def _adapters() -> dict[ClientId, ClientAdapter]:
    family = current_os_family()
    return {
        ClientId.CLAUDE_CODE: ClaudeCodeAdapter(family),
        ClientId.CLAUDE_DESKTOP: ClaudeDesktopAdapter(desktop_family()),
        ClientId.CODEX: CodexAdapter(family),
        ClientId.GEMINI: GeminiAdapter(family),
    }


CASES: list[tuple[str, ClientId, Scope, Writer]] = [
    ("claude-code-user", ClientId.CLAUDE_CODE, Scope.USER, _claude(Scope.USER)),
    ("claude-code-local", ClientId.CLAUDE_CODE, Scope.LOCAL, _claude(Scope.LOCAL)),
    ("claude-code-project", ClientId.CLAUDE_CODE, Scope.PROJECT, _claude(Scope.PROJECT)),
    ("claude-desktop-user", ClientId.CLAUDE_DESKTOP, Scope.USER, _desktop),
    ("codex-user", ClientId.CODEX, Scope.USER, _codex(Scope.USER)),
    ("codex-project", ClientId.CODEX, Scope.PROJECT, _codex(Scope.PROJECT)),
    ("gemini-user", ClientId.GEMINI, Scope.USER, _gemini(Scope.USER)),
    ("gemini-project", ClientId.GEMINI, Scope.PROJECT, _gemini(Scope.PROJECT)),
]


def _document(
    adapter: ClientAdapter, path: Path, env: dict[str, str], project: Path, scope: Scope
) -> ConfigDocument:
    for location in adapter.locations(env, project):
        if location.path == path and location.scope is scope:
            return adapter.read(location)
    raise AssertionError(f"{adapter.client.value} lists no {scope.value} location at the fixture")


def _parsed_entry(raw: bytes, path: Path, locator: tuple[str, ...]) -> dict[str, object]:
    node: object = tomllib.loads(raw.decode("utf-8")) if path.suffix == ".toml" else json.loads(raw)
    for key in locator:
        assert isinstance(node, dict)
        node = node[key]
    assert isinstance(node, dict)
    return node


@pytest.mark.parametrize(
    ("client", "scope", "writer"), [c[1:] for c in CASES], ids=[c[0] for c in CASES]
)
@PROPERTY_SETTINGS
@given(command=_COMMANDS, args=_ARGS, proxy_dir=_TEXT.filter(lambda s: s.strip(" ") == s))
def test_wrap_then_unwrap_gives_back_entry_and_bytes(
    tmp_path: Path,
    client: ClientId,
    scope: Scope,
    writer: Writer,
    command: str,
    args: list[str],
    proxy_dir: str,
) -> None:
    root = _fresh(tmp_path)
    servers: dict[str, ServerSpec] = {
        "target": {"command": command, "args": args, "env": {"API_KEY": "fake-value"}},
        "neighbour": {"command": "npx", "args": ["-y", "other"]},
    }
    path, env, project = writer(root, servers)
    adapter = _adapters()[client]
    document = _document(adapter, path, env, project, scope)
    original = document.raw
    target = next(e for e in document.entries if e.name == "target")
    assert (target.command, list(target.args)) == (command, args)
    before = entry_body(document, target.locator)
    assert before is not None

    if scope is Scope.PROJECT:
        spec = WrapSpec(proxy_command=PROXY_NAME, server_id="target")
    else:
        bin_dir = root / "bin" / (proxy_dir.replace("/", "_").replace("\\", "_") or "x")
        spec = WrapSpec(
            proxy_command=str(bin_dir / "mcp-security-proxy"),
            server_id="target",
            policy=root / "conf dir" / "policy.toml",
        )
    wrapped = adapter.wrap(document, target, spec)
    path.write_bytes(wrapped)
    after = adapter.read(document.location)

    # Only command and args changed; the original follows "--" verbatim (plan 4.3).
    body = _parsed_entry(wrapped, path, target.locator)
    head = ["run", "--server-id", "target"]
    if spec.policy is not None:
        head += ["--policy", str(spec.policy)]
    assert body["command"] == spec.proxy_command
    assert body["args"] == [*head, "--", command, *args]
    assert body["env"] == {"API_KEY": "fake-value"}
    neighbour = next(e for e in document.entries if e.name == "neighbour")
    assert _parsed_entry(wrapped, path, neighbour.locator) == _parsed_entry(
        original, path, neighbour.locator
    )

    digest = current_entry_digest(after, target.locator)
    assert digest is not None
    record = ProtectedRecord(
        server_id="target",
        client=client,
        scope=scope,
        path=path,
        locator=target.locator,
        name="target",
        original_entry=before,
        wrapped_digest=digest,
        backup_id="20261129T101500Z-3f9c2a1b",
        created_at=datetime(2026, 11, 29, tzinfo=UTC),
    )
    restored = adapter.unwrap(after, record)
    assert restored == original
    path.write_bytes(restored)
    assert entry_body(adapter.read(document.location), target.locator) == before


_NAMES = st.one_of(
    st.text(min_size=1, max_size=80),
    st.sampled_from(["gh", "gh-claude", "gh-codex-2", "my server", "_x", "a" * 70, "日本"]),
)
_UPSTREAMS = st.builds(fingerprint, _COMMANDS, _ARGS)


@settings(max_examples=200, deadline=None)
@given(
    st.lists(
        st.tuples(
            _NAMES,
            st.one_of(_UPSTREAMS, st.sampled_from(["f" * 64])),
            st.sampled_from(list(ClientId)),
        ),
        max_size=25,
    )
)
def test_derived_ids_are_valid_and_unique_per_fingerprint(
    plan: list[tuple[str, str, ClientId]],
) -> None:
    taken: dict[str, str] = {}
    for name, upstream, client in plan:
        server_id = derive_server_id(name, upstream, client, taken)
        assert SERVER_ID_PATTERN.fullmatch(server_id)
        # Never an ID that already names another upstream (plan 4.5).
        assert taken.get(server_id, upstream) == upstream
        taken[server_id] = upstream
        # The same entry derives the same ID again (reuse, not a new suffix).
        assert derive_server_id(name, upstream, client, taken) == server_id
