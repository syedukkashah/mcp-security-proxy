"""Wrapping and unwrapping Codex ``config.toml`` entries (ADR-0016; plan 4.3, 4.4, 4.8).

The editor works on the ``tomlkit`` tree, so comments, layout and string quoting survive, and
the result is checked with ``tomllib``. Files live under ``tmp_path`` only.
"""

from __future__ import annotations

import tomllib
from datetime import UTC, datetime
from pathlib import Path

import pytest
import tomlkit
from clients_support import codex_fixture

from mcp_security_proxy.clients._jsonconfig import BOM
from mcp_security_proxy.clients.codex import CodexAdapter, _finish
from mcp_security_proxy.clients.edit import (
    PROXY_NAME,
    WrapRefused,
    current_entry_digest,
    entry_body,
)
from mcp_security_proxy.clients.locations import OsFamily
from mcp_security_proxy.clients.model import (
    ClientId,
    ConfigDocument,
    ConfigLocation,
    EntryState,
    ProtectedRecord,
    Scope,
    ServerEntry,
    WrapSpec,
)

WIN_PROXY = r"C:\Program Files\mcp tools\mcp-security-proxy.exe"
POSIX_PROXY = "/opt/my tools/bin/mcp-security-proxy"


def _location(path: Path, scope: Scope = Scope.USER) -> ConfigLocation:
    return ConfigLocation(
        client=ClientId.CODEX,
        scope=scope,
        path=path,
        project_root=path.parent.parent if scope is Scope.PROJECT else None,
        writable=True,
    )


def _spec(tmp_path: Path, server_id: str = "gh", proxy: str = WIN_PROXY) -> WrapSpec:
    return WrapSpec(
        proxy_command=proxy, server_id=server_id, policy=tmp_path / "my policies" / "policy.toml"
    )


def _entry(document: ConfigDocument, name: str) -> ServerEntry:
    return next(e for e in document.entries if e.name == name)


def protect(
    adapter: CodexAdapter, document: ConfigDocument, name: str, spec: WrapSpec
) -> tuple[ConfigDocument, ProtectedRecord]:
    entry = _entry(document, name)
    original = entry_body(document, entry.locator)
    assert original is not None
    document.location.path.write_bytes(adapter.wrap(document, entry, spec))
    after = adapter.read(document.location)
    assert after.problem is None
    digest = current_entry_digest(after, entry.locator)
    assert digest is not None
    return after, ProtectedRecord(
        server_id=spec.server_id,
        client=entry.client,
        scope=entry.scope,
        path=entry.path,
        locator=entry.locator,
        name=entry.name,
        original_entry=original,
        wrapped_digest=digest,
        backup_id="20261129T101500Z-3f9c2a1b",
        created_at=datetime(2026, 11, 29, tzinfo=UTC),
    )


def _file(tmp_path: Path, text: str, *, raw_prefix: bytes = b"") -> Path:
    path = tmp_path / "codex" / "config.toml"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(raw_prefix + text.encode("utf-8"))
    return path


COMMENTED = """\
# Codex configuration (comment kept)
model = "o3"  # inline comment

[mcp_servers.gh]
# the GitHub server
command = 'C:\\tools\\npx.cmd' # literal string
args = ['-y', "pkg", 'say "hi"']
startup_timeout_sec = 5

[mcp_servers.gh.env]
TOKEN = 'secret'

[mcp_servers.multi]
command = "node"
args = [
  "a", # first
  "b",
]

[mcp_servers.noargs]
command = "srv"
# trailing comment
cwd = "/x"

[mcp_servers.empty]
command = "x"
args = []

[mcp_servers.inline]
command = "y"
env = { A = "1" }
args = ["one"]

[projects.'C:\\work']
trust_level = "trusted"
"""

NAMES = ["gh", "multi", "noargs", "empty", "inline"]


@pytest.mark.parametrize("name", NAMES)
@pytest.mark.parametrize("variant", ["plain", "bom", "crlf", "bom-crlf"])
def test_wrap_then_unwrap_is_byte_identical(tmp_path: Path, name: str, variant: str) -> None:
    text = COMMENTED.replace("\n", "\r\n") if "crlf" in variant else COMMENTED
    path = _file(tmp_path, text, raw_prefix=BOM if "bom" in variant else b"")
    adapter = CodexAdapter(OsFamily.WINDOWS)
    document = adapter.read(_location(path))
    assert document.problem is None
    before = tomllib.loads(text)

    after, record = protect(adapter, document, name, _spec(tmp_path))
    assert after.raw.startswith(BOM) == ("bom" in variant)
    wrapped_text = after.raw.removeprefix(BOM).decode("utf-8")
    assert "# Codex configuration (comment kept)" in wrapped_text
    assert "# trailing comment" in wrapped_text
    assert "# first" in wrapped_text
    entry = _entry(after, name)
    assert entry.state is EntryState.WRAPPED_UNMANAGED
    original = before["mcp_servers"][name]
    tail = ("--", original["command"], *original.get("args", []))
    assert entry.args[entry.args.index("--") :] == tail
    # Nothing outside the entry's command and args changed.
    data = tomllib.loads(wrapped_text)
    for key in ("command", "args"):
        data["mcp_servers"][name].pop(key)
        before["mcp_servers"][name].pop(key, None)
    assert data == before

    assert adapter.unwrap(after, record) == document.raw


def test_string_styles_are_kept(tmp_path: Path) -> None:
    path = _file(tmp_path, COMMENTED)
    adapter = CodexAdapter(OsFamily.WINDOWS)
    after, _ = protect(adapter, adapter.read(_location(path)), "gh", _spec(tmp_path))
    text = after.raw.decode("utf-8")
    # The proxy path takes the literal quoting of the command it replaces; the original command
    # moves into args with its own quoting, and existing items keep theirs.
    assert f"command = '{WIN_PROXY}' # literal string" in text
    assert "'C:\\tools\\npx.cmd', '-y', \"pkg\", 'say \"hi\"']" in text


def test_codex_written_file_round_trips(tmp_path: Path) -> None:
    fx = codex_fixture(
        tmp_path,
        user_servers={
            "gh": {"command": "C:\\Program Files\\node\\npx.cmd", "args": ["-y", "a b", "--"]},
            "plain": {"command": "uvx", "args": ["srv"], "env": {"K": "v"}},
        },
    )
    adapter = CodexAdapter(OsFamily.WINDOWS)
    for name in ("gh", "plain"):
        document = adapter.read(_location(fx.user_file))
        after, record = protect(adapter, document, name, _spec(tmp_path, name))
        assert adapter.unwrap(after, record) == document.raw
        fx.user_file.write_bytes(document.raw)


def test_posix_proxy_path_with_spaces(tmp_path: Path) -> None:
    path = _file(tmp_path, '[mcp_servers.gh]\ncommand = "/usr/bin/npx"\nargs = ["gh"]\n')
    adapter = CodexAdapter(OsFamily.LINUX)
    document = adapter.read(_location(path))
    after, record = protect(adapter, document, "gh", _spec(tmp_path, proxy=POSIX_PROXY))
    assert _entry(after, "gh").command == POSIX_PROXY
    assert adapter.unwrap(after, record) == document.raw
    with pytest.raises(WrapRefused, match="absolute path"):
        CodexAdapter(OsFamily.WINDOWS).wrap(
            document, _entry(document, "gh"), _spec(tmp_path, proxy=POSIX_PROXY)
        )


def test_project_file_gets_the_bare_name_and_no_policy(tmp_path: Path) -> None:
    project = tmp_path / "project"
    path = project / ".codex" / "config.toml"
    path.parent.mkdir(parents=True)
    path.write_bytes(b'[mcp_servers.gh]\ncommand = "npx"\nargs = ["gh"]\n')
    adapter = CodexAdapter(OsFamily.WINDOWS)
    document = adapter.read(_location(path, Scope.PROJECT))
    with pytest.raises(WrapRefused, match="bare name"):
        adapter.wrap(document, _entry(document, "gh"), _spec(tmp_path))
    after, record = protect(
        adapter, document, "gh", WrapSpec(proxy_command=PROXY_NAME, server_id="gh")
    )
    text = after.raw.decode("utf-8")
    assert text == (
        '[mcp_servers.gh]\ncommand = "mcp-security-proxy"\n'
        'args = ["run", "--server-id", "gh", "--", "npx", "gh"]\n'
    )
    assert str(tmp_path) not in text
    assert adapter.unwrap(after, record) == document.raw


def test_protect_twice_is_a_no_op(tmp_path: Path) -> None:
    path = _file(tmp_path, COMMENTED)
    adapter = CodexAdapter(OsFamily.WINDOWS)
    after, _ = protect(adapter, adapter.read(_location(path)), "gh", _spec(tmp_path))
    with pytest.raises(WrapRefused, match="wrapped-unmanaged"):
        adapter.wrap(after, _entry(after, "gh"), _spec(tmp_path))


def test_refuses_non_round_trippable_and_merged_entries(tmp_path: Path) -> None:
    fx = codex_fixture(
        tmp_path,
        user_servers={"gh": {"command": "npx"}, "solo": {"command": "uvx"}},
        project_servers={"gh": {"command": "npx"}},
    )
    adapter = CodexAdapter(OsFamily.WINDOWS)
    documents = adapter.resolve([adapter.read(x) for x in adapter.locations(fx.env, fx.project)])
    user = next(d for d in documents if d.location.scope is Scope.USER)
    with pytest.raises(WrapRefused, match="not-supported"):
        adapter.wrap(user, _entry(user, "gh"), _spec(tmp_path))
    # The unresolved document still knows the entry; the resolved entry is refused all the same.
    raw_user = adapter.read(user.location)
    with pytest.raises(WrapRefused, match="not-supported"):
        adapter.wrap(raw_user, _entry(user, "gh"), _spec(tmp_path))
    adapter.wrap(user, _entry(user, "solo"), _spec(tmp_path, "solo"))


def test_unwrap_after_an_unrelated_change_restores_only_the_entry(tmp_path: Path) -> None:
    path = _file(tmp_path, COMMENTED)
    adapter = CodexAdapter(OsFamily.WINDOWS)
    document = adapter.read(_location(path))
    after, record = protect(adapter, document, "gh", _spec(tmp_path))
    path.write_bytes(after.raw.replace(b'model = "o3"', b'model = "o4"'))
    changed = adapter.read(_location(path))
    restored = adapter.unwrap(changed, record)
    assert restored == document.raw.replace(b'model = "o3"', b'model = "o4"')


def test_unwrap_of_an_edited_entry_assigns_the_original_values(tmp_path: Path) -> None:
    path = _file(tmp_path, COMMENTED)
    adapter = CodexAdapter(OsFamily.WINDOWS)
    document = adapter.read(_location(path))
    after, record = protect(adapter, document, "noargs", _spec(tmp_path))
    edited = after.raw.replace(b'"--", "srv"]', b'"--", "srv", "--extra"]')
    assert edited != after.raw
    path.write_bytes(edited)
    changed = adapter.read(_location(path))
    restored = tomllib.loads(adapter.unwrap(changed, record).decode("utf-8"))
    assert restored["mcp_servers"]["noargs"] == {"command": "srv", "cwd": "/x"}


# Line endings: a CRLF file stays CRLF, an LF file stays LF (plan 4.8).
ENDINGS = {
    "no-args": '[mcp_servers.s]\ncommand = "srv"\n# comment\ncwd = "/x"\n\n[other]\na = 1\n',
    "dotted-no-args": '[mcp_servers]\ns.command = "srv"\n\n[other]\na = 1\n',
    "single-line": '[mcp_servers.s]\ncommand = "srv"\nargs = ["a", "b"]\n\n[other]\na = 1\n',
    "multi-line": '[mcp_servers.s]\ncommand = "srv"\nargs = [\n  "a", # first\n  "b",\n]\n',
}


def _bare_lf(raw: bytes) -> int:
    return raw.count(b"\n") - raw.count(b"\r\n")


@pytest.mark.parametrize("layout", list(ENDINGS))
@pytest.mark.parametrize("crlf", [True, False], ids=["crlf", "lf"])
def test_wrap_keeps_the_line_ending_style(tmp_path: Path, layout: str, crlf: bool) -> None:
    text = ENDINGS[layout].replace("\n", "\r\n") if crlf else ENDINGS[layout]
    path = _file(tmp_path, text)
    adapter = CodexAdapter(OsFamily.WINDOWS)
    document = adapter.read(_location(path))

    after, record = protect(adapter, document, "s", _spec(tmp_path, "s"))

    if crlf:
        assert _bare_lf(after.raw) == 0, after.raw
    else:
        assert b"\r" not in after.raw, after.raw
    assert adapter.unwrap(after, record) == document.raw


def test_unwrap_that_adds_args_back_keeps_crlf(tmp_path: Path) -> None:
    text = ENDINGS["single-line"].replace("\n", "\r\n")
    path = _file(tmp_path, text)
    adapter = CodexAdapter(OsFamily.WINDOWS)
    document = adapter.read(_location(path))
    after, record = protect(adapter, document, "s", _spec(tmp_path, "s"))
    lines = after.raw.split(b"\r\n")
    path.write_bytes(b"\r\n".join(line for line in lines if not line.startswith(b"args =")))
    changed = adapter.read(_location(path))

    restored = adapter.unwrap(changed, record)

    assert _bare_lf(restored) == 0, restored
    assert tomllib.loads(restored.decode("utf-8")) == tomllib.loads(text)


def test_finish_refuses_a_result_that_mixes_line_endings(tmp_path: Path) -> None:
    text = ENDINGS["no-args"]
    path = _file(tmp_path, text.replace("\n", "\r\n"))
    adapter = CodexAdapter(OsFamily.WINDOWS)
    document = adapter.read(_location(path))
    # Same data, but one line ends in a bare LF: only the line-ending check can object.
    mixed = tomlkit.parse(text.replace("\n", "\r\n").replace('"srv"\r\n', '"srv"\n'))
    with pytest.raises(WrapRefused, match="mix line endings"):
        _finish(document, mixed, ("mcp_servers", "s"), "srv", None, has_args=False)
