"""Property tests for wrapping and unwrapping (Phase 5 plan 4.3, 4.5, 4.9; ADR-0016).

For generated commands and arguments (spaces, quotes, ``--``, unicode, Windows and POSIX paths),
wrapping an entry and unwrapping it again gives back the original entry and the original file
bytes, for every client's format (JSON and TOML) and every writable scope. Derived server IDs
are valid and unique per upstream fingerprint for generated names and upstreams.

Files are built with ``clients_support`` under ``tmp_path`` only.
"""

from __future__ import annotations

import itertools
from datetime import UTC, datetime
from pathlib import Path

import pytest
from clients_cases import CASE_IDS, CASES, Case, adapter_for, parsed_entry, read_document
from clients_support import ServerSpec
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from mcp_security_proxy.clients.edit import (
    PROXY_NAME,
    current_entry_digest,
    derive_server_id,
    entry_body,
)
from mcp_security_proxy.clients.model import ClientId, ProtectedRecord, Scope, WrapSpec, fingerprint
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


@pytest.mark.parametrize("case", CASES, ids=CASE_IDS)
@PROPERTY_SETTINGS
@given(command=_COMMANDS, args=_ARGS, proxy_dir=_TEXT.filter(lambda s: s.strip(" ") == s))
def test_wrap_then_unwrap_gives_back_entry_and_bytes(
    tmp_path: Path,
    case: Case,
    command: str,
    args: list[str],
    proxy_dir: str,
) -> None:
    root = _fresh(tmp_path)
    servers: dict[str, ServerSpec] = {
        "target": {"command": command, "args": args, "env": {"API_KEY": "fake-value"}},
        "neighbour": {"command": "npx", "args": ["-y", "other"]},
    }
    written = case.write(root, servers)
    path, scope = written.path, case.scope
    adapter = adapter_for(case.client)
    document = read_document(case, written)
    original = document.raw
    target = next(e for e in document.entries if e.name == "target")
    assert (target.command, list(target.args)) == (command, args)
    before = entry_body(document, target.locator)
    assert before is not None

    if scope is Scope.PROJECT:
        spec = WrapSpec(proxy_command=PROXY_NAME, server_id="target")
    else:
        # One directory name: no separator and no character Windows forbids in a name
        # ("0:" would even read as a drive and make the joined path relative).
        segment = "".join("_" if ch in '/\\:<>"|?*' else ch for ch in proxy_dir)
        bin_dir = root / "bin" / (segment or "x")
        spec = WrapSpec(
            proxy_command=str(bin_dir / "mcp-security-proxy"),
            server_id="target",
            policy=root / "conf dir" / "policy.toml",
        )
    wrapped = adapter.wrap(document, target, spec)
    path.write_bytes(wrapped)
    after = adapter.read(document.location)

    # Only command and args changed; the original follows "--" verbatim (plan 4.3).
    body = parsed_entry(path, target.locator, wrapped)
    head = ["run", "--server-id", "target"]
    if spec.policy is not None:
        head += ["--policy", str(spec.policy)]
    assert body["command"] == spec.proxy_command
    assert body["args"] == [*head, "--", command, *args]
    assert body["env"] == {"API_KEY": "fake-value"}
    neighbour = next(e for e in document.entries if e.name == "neighbour")
    assert parsed_entry(path, neighbour.locator, wrapped) == parsed_entry(
        path, neighbour.locator, original
    )

    digest = current_entry_digest(after, target.locator)
    assert digest is not None
    record = ProtectedRecord(
        server_id="target",
        client=case.client,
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
