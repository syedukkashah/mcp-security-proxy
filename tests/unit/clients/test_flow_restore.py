"""``restore`` over fixture configurations (Phase 5 plan 4.9, ADR-0016 decision 9)."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path

import pytest
from clients_fakes import FakePrompter
from clients_support import (
    claude_code_fixture,
    codex_fixture,
    gemini_fixture,
    json_text,
    stdio_server,
)
from test_flow_support import (
    ARG_SECRET,
    ENV_SECRET,
    HOSTILE_NAME,
    URL_SECRET,
    entry,
    make_context,
    snapshot,
)

from mcp_security_proxy.clients import flow
from mcp_security_proxy.clients.backup import BACKUPS_DIR
from mcp_security_proxy.clients.display import escape
from mcp_security_proxy.clients.fileio import LOCK_NAME
from mcp_security_proxy.clients.flow import (
    EXIT_FAILED,
    EXIT_OK,
    FlowContext,
    protect,
    restore,
    restore_whole_file,
)
from mcp_security_proxy.clients.state import load_state

Setup = Callable[[Path], tuple[FlowContext, Path]]


def _claude_project(root: Path) -> tuple[FlowContext, Path]:
    fx = claude_code_fixture(
        root, project_servers={"gh": stdio_server("npx", ["gh"], {"T": ENV_SECRET})}
    )
    return make_context(root, fx.env, fx.project), fx.project_file


def _claude_user(root: Path) -> tuple[FlowContext, Path]:
    fx = claude_code_fixture(
        root,
        user_servers={"files": stdio_server("npx", ["files"])},
        extra_user_data={"numStartups": 3, "theme": "dark"},
    )
    return make_context(root, fx.env, fx.project), fx.user_file


def _claude_local(root: Path) -> tuple[FlowContext, Path]:
    fx = claude_code_fixture(root, local_servers={"notes": stdio_server("uvx", ["notes"])})
    return make_context(root, fx.env, fx.project), fx.user_file


def _codex_user(root: Path) -> tuple[FlowContext, Path]:
    fx = codex_fixture(
        root,
        user_servers={"docs": {"command": "npx", "args": ["docs"], "env": {"K": ENV_SECRET}}},
        extra_user_toml='# comment\nmodel = "o3"',
    )
    return make_context(root, fx.env, fx.project), fx.user_file


def _codex_project(root: Path) -> tuple[FlowContext, Path]:
    fx = codex_fixture(root, project_servers={"db": {"command": "db-mcp", "args": []}})
    return make_context(root, fx.env, fx.project), fx.project_file


def _gemini_user(root: Path) -> tuple[FlowContext, Path]:
    fx = gemini_fixture(root, user_servers={"search": stdio_server("npx", ["search"])})
    return make_context(root, fx.env, fx.project), fx.user_file


def _gemini_project(root: Path) -> tuple[FlowContext, Path]:
    fx = gemini_fixture(root, project_servers={"lint": stdio_server("lint")})
    return make_context(root, fx.env, fx.project), fx.project_file


SETUPS = [
    _claude_project,
    _claude_user,
    _claude_local,
    _codex_user,
    _codex_project,
    _gemini_user,
    _gemini_project,
]


def _protect_all(ctx: FlowContext, servers: int = 1) -> None:
    prompter = FakePrompter.scripted([True] * servers + [True])
    assert protect(ctx, prompter, dry_run=False) == EXIT_OK


@pytest.mark.parametrize("setup", SETUPS, ids=lambda s: s.__name__.lstrip("_"))
def test_protect_then_restore_is_byte_identical(tmp_path: Path, setup: Setup) -> None:
    ctx, path = setup(tmp_path)
    original = path.read_bytes()
    _protect_all(ctx)
    assert path.read_bytes() != original
    prompter = FakePrompter.scripted([True, True])

    assert restore(ctx, prompter) == EXIT_OK

    assert path.read_bytes() == original
    assert load_state(ctx.data_root).records == ()
    assert ctx.policy_path.exists()
    assert "The policy is kept" in prompter.text


def test_restore_twice_changes_nothing(tmp_path: Path) -> None:
    ctx, _path = _claude_user(tmp_path)
    _protect_all(ctx)
    restore(ctx, FakePrompter.scripted([True, True]))
    before = snapshot(tmp_path)
    second = FakePrompter.scripted([])

    assert restore(ctx, second) == EXIT_OK

    assert snapshot(tmp_path) == before
    assert "Nothing to restore." in second.text


def test_restore_after_unrelated_edit_restores_only_the_entry(tmp_path: Path) -> None:
    ctx, path = _claude_user(tmp_path)
    original_entry = entry(path, "mcpServers", "files")
    _protect_all(ctx)
    data = json.loads(path.read_text("utf-8"))
    data["numStartups"] = 99
    path.write_text(json_text(data), "utf-8")
    prompter = FakePrompter.scripted([True, True])

    assert restore(ctx, prompter) == EXIT_OK

    assert entry(path, "mcpServers", "files") == original_entry
    assert entry(path, "numStartups") == 99
    assert load_state(ctx.data_root).records == ()


def _edit_wrapped_entry(path: Path) -> None:
    data = json.loads(path.read_text("utf-8"))
    data["mcpServers"]["files"]["args"].append("--verbose")
    path.write_text(json_text(data), "utf-8")


def test_edited_wrapped_entry_is_refused_without_force(tmp_path: Path) -> None:
    ctx, path = _claude_user(tmp_path)
    _protect_all(ctx)
    _edit_wrapped_entry(path)
    before = snapshot(tmp_path)
    prompter = FakePrompter.scripted([])

    assert restore(ctx, prompter) == EXIT_FAILED

    assert snapshot(tmp_path) == before
    assert "--force" in prompter.text
    assert len(load_state(ctx.data_root).records) == 1


def test_edited_wrapped_entry_with_force_still_asks(tmp_path: Path) -> None:
    ctx, path = _claude_user(tmp_path)
    original_entry = entry(path, "mcpServers", "files")
    _protect_all(ctx)
    _edit_wrapped_entry(path)
    declined = FakePrompter.scripted([False])
    before = snapshot(tmp_path)

    assert restore(ctx, declined, force=True) == EXIT_OK
    assert snapshot(tmp_path) == before

    prompter = FakePrompter.scripted([True, True])
    assert restore(ctx, prompter, force=True) == EXIT_OK

    assert entry(path, "mcpServers", "files") == original_entry
    assert load_state(ctx.data_root).records == ()


@pytest.mark.parametrize("force", [False, True])
def test_record_in_a_file_that_does_not_parse_is_kept(tmp_path: Path, force: bool) -> None:
    ctx, path = _claude_user(tmp_path)
    _protect_all(ctx)
    records = load_state(ctx.data_root).records
    broken = path.read_bytes()[:-5]  # cut off the closing braces
    path.write_bytes(broken)
    before = snapshot(tmp_path)
    prompter = FakePrompter.scripted([])

    assert restore(ctx, prompter, force=force) == EXIT_FAILED

    assert snapshot(tmp_path) == before
    assert path.read_bytes() == broken
    assert load_state(ctx.data_root).records == records
    assert prompter.questions == []
    lines = [line for line in prompter.text.splitlines() if line.startswith("Not restored:")]
    assert lines == [
        f"Not restored: claude-code user {escape(str(path))} (unparseable): the file does not"
        " parse, so no server in it can be read; it is never written"
    ]
    assert "edited or removed" not in prompter.text
    assert "no longer in" not in prompter.text


def test_entry_removed_from_a_file_that_parses_is_gone_with_force(tmp_path: Path) -> None:
    ctx, path = _claude_user(tmp_path)
    _protect_all(ctx)
    data = json.loads(path.read_text("utf-8"))
    del data["mcpServers"]["files"]
    path.write_text(json_text(data), "utf-8")
    after_edit = path.read_bytes()

    refused = FakePrompter.scripted([])
    assert restore(ctx, refused) == EXIT_FAILED
    assert "--force" in refused.text
    assert len(load_state(ctx.data_root).records) == 1

    prompter = FakePrompter.scripted([True])
    assert restore(ctx, prompter, force=True) == EXIT_OK

    assert path.read_bytes() == after_edit
    assert "is no longer in" in prompter.text
    assert "Not restored:" not in prompter.text
    assert load_state(ctx.data_root).records == ()


def test_two_protects_then_restore_undoes_the_chain(tmp_path: Path) -> None:
    fx = claude_code_fixture(
        tmp_path,
        user_servers={"a": stdio_server("a-mcp"), "b": stdio_server("b-mcp")},
    )
    ctx = make_context(tmp_path, fx.env, fx.project)
    original = fx.user_file.read_bytes()
    assert protect(ctx, FakePrompter.scripted([True, False, True]), dry_run=False) == EXIT_OK
    assert protect(ctx, FakePrompter.scripted([True, True]), dry_run=False) == EXIT_OK
    assert len(list((ctx.data_root / BACKUPS_DIR).iterdir())) == 2
    assert {r.backup_id for r in load_state(ctx.data_root).records}.__len__() == 2

    assert restore(ctx, FakePrompter.scripted([True, True, True])) == EXIT_OK

    assert fx.user_file.read_bytes() == original


def test_restore_one_server_of_a_chain(tmp_path: Path) -> None:
    fx = claude_code_fixture(
        tmp_path,
        user_servers={"a": stdio_server("a-mcp"), "b": stdio_server("b-mcp")},
    )
    ctx = make_context(tmp_path, fx.env, fx.project)
    original_a = entry(fx.user_file, "mcpServers", "a")
    assert protect(ctx, FakePrompter.scripted([True, False, True]), dry_run=False) == EXIT_OK
    assert protect(ctx, FakePrompter.scripted([True, True]), dry_run=False) == EXIT_OK

    assert restore(ctx, FakePrompter.scripted([True, True]), server_ids=["a"]) == EXIT_OK

    assert entry(fx.user_file, "mcpServers", "a") == original_a
    assert entry(fx.user_file, "mcpServers", "b", "args")[:3] == ["run", "--server-id", "b"]
    assert [r.server_id for r in load_state(ctx.data_root).records] == ["b"]


def test_unknown_server_id_fails(tmp_path: Path) -> None:
    ctx, _path = _claude_user(tmp_path)
    _protect_all(ctx)
    prompter = FakePrompter.scripted([])

    assert restore(ctx, prompter, server_ids=["nope"]) == EXIT_FAILED

    assert "No protected server has the ID" in prompter.text


def test_wrapped_unmanaged_entry_is_rebuilt_from_the_args(tmp_path: Path) -> None:
    wrapped = stdio_server(
        "mcp-security-proxy", ["run", "--server-id", "gh", "--", "npx", "-y", "gh-mcp"]
    )
    fx = claude_code_fixture(tmp_path, project_servers={"gh": wrapped})
    ctx = make_context(tmp_path, fx.env, fx.project)
    prompter = FakePrompter.scripted([True, True])

    assert restore(ctx, prompter) == EXIT_OK

    restored = entry(fx.project_file, "mcpServers", "gh")
    assert restored["command"] == "npx"
    assert restored["args"] == ["-y", "gh-mcp"]
    assert "rebuilt from the arguments" in prompter.text


def test_wrapped_entry_in_a_file_with_comments_is_not_restored_and_says_why(
    tmp_path: Path,
) -> None:
    wrapped = stdio_server(
        "mcp-security-proxy",
        ["run", "--server-id", "gh", "--", "npx", "--token", ARG_SECRET],
        {"API_KEY": ENV_SECRET},
    )
    fx = gemini_fixture(tmp_path, user_servers={"gh": wrapped}, comments=True)
    ctx = make_context(tmp_path, fx.env, fx.project)
    before = snapshot(tmp_path)
    prompter = FakePrompter.scripted([])

    assert restore(ctx, prompter) == EXIT_OK

    assert snapshot(tmp_path) == before
    assert prompter.questions == []
    lines = [line for line in prompter.text.splitlines() if line.startswith("Not restored:")]
    path = escape(str(fx.user_file))
    assert lines == [
        f"Not restored: gemini user {path} (not_round_trippable): writing it would change bytes"
        " the client wrote, e.g. comments or formatting; it is never written"
    ]
    for value in (ENV_SECRET, ARG_SECRET, "API_KEY"):
        assert value not in prompter.text
    # Asking for another server ID says nothing about this file.
    other = FakePrompter.scripted([])
    assert restore(ctx, other, server_ids=["other"]) == EXIT_FAILED
    assert "Not restored:" not in other.text


def test_whole_file_restore_shows_what_is_lost(tmp_path: Path) -> None:
    ctx, path = _claude_user(tmp_path)
    original = path.read_bytes()
    _protect_all(ctx)
    data = json.loads(path.read_text("utf-8"))
    data["theme"] = "light"
    path.write_text(json_text(data), "utf-8")
    backup_id = load_state(ctx.data_root).records[0].backup_id
    prompter = FakePrompter.scripted([True, True])

    assert restore_whole_file(ctx, prompter, backup_id=backup_id, dry_run=False) == EXIT_OK

    assert path.read_bytes() == original
    assert "discards every difference" in prompter.text
    assert '-      "command": ' in prompter.text or '"--server-id"' in prompter.text
    assert load_state(ctx.data_root).records == ()


def test_whole_file_dry_run_writes_nothing(tmp_path: Path) -> None:
    ctx, _path = _codex_user(tmp_path)
    _protect_all(ctx)
    backup_id = load_state(ctx.data_root).records[0].backup_id
    before = snapshot(tmp_path)
    prompter = FakePrompter.scripted([])

    assert restore_whole_file(ctx, prompter, backup_id=backup_id, dry_run=True) == EXIT_OK

    assert snapshot(tmp_path) == before
    assert ENV_SECRET not in prompter.text


def test_restore_dry_run_asks_nothing(tmp_path: Path) -> None:
    ctx, _path = _claude_user(tmp_path)
    _protect_all(ctx)
    before = snapshot(tmp_path)
    prompter = FakePrompter.scripted([])

    assert restore(ctx, prompter, dry_run=True) == EXIT_OK

    assert snapshot(tmp_path) == before
    assert "Dry run: nothing was written." in prompter.text


def test_restore_declined_writes_nothing(tmp_path: Path) -> None:
    ctx, _path = _claude_user(tmp_path)
    _protect_all(ctx)
    before = snapshot(tmp_path)

    assert restore(ctx, FakePrompter.scripted([True, False])) == EXIT_OK

    assert snapshot(tmp_path) == before


def test_restore_output_masks_secrets_and_escapes(tmp_path: Path) -> None:
    hostile = stdio_server(
        "npx",
        ["--api-key", ARG_SECRET, f"https://u:{URL_SECRET}@example.test/?k=v"],
        {"TOKEN": ENV_SECRET},
    )
    fx = claude_code_fixture(tmp_path, user_servers={HOSTILE_NAME: hostile})
    ctx = make_context(tmp_path, fx.env, fx.project)
    original = fx.user_file.read_bytes()
    _protect_all(ctx)
    data = json.loads(fx.user_file.read_text("utf-8"))
    data["extra"] = True
    fx.user_file.write_text(json_text(data), "utf-8")
    dry = FakePrompter.scripted([])
    restore(ctx, dry, dry_run=True)
    real = FakePrompter.scripted([True, True])

    assert restore(ctx, real) == EXIT_OK

    for prompter in (dry, real):
        text = prompter.text + "".join(prompter.questions)
        for secret in (ENV_SECRET, ARG_SECRET, URL_SECRET):
            assert secret not in text
        assert all(ch == "\n" or 0x20 <= ord(ch) < 0x7F for ch in text)
    assert (
        entry(fx.user_file, "mcpServers", HOSTILE_NAME)
        == json.loads(original)["mcpServers"][HOSTILE_NAME]
    )


def test_restore_with_missing_file_keeps_the_record(tmp_path: Path) -> None:
    ctx, path = _gemini_project(tmp_path)
    _protect_all(ctx)
    path.unlink()
    prompter = FakePrompter.scripted([])

    restore(ctx, prompter)

    assert "no longer exists" in prompter.text
    assert len(load_state(ctx.data_root).records) == 1


def test_restore_with_lock_held_changes_nothing(tmp_path: Path) -> None:
    ctx, _path = _claude_user(tmp_path)
    _protect_all(ctx)
    (ctx.data_root / LOCK_NAME).write_text("held\n", "utf-8")
    before = snapshot(tmp_path)
    prompter = FakePrompter.scripted([True, True])

    assert restore(ctx, prompter) == EXIT_FAILED

    assert snapshot(tmp_path) == before
    assert "holds the lock" in prompter.text
    assert len(load_state(ctx.data_root).records) == 1


@pytest.mark.parametrize("setup", SETUPS, ids=lambda s: s.__name__.lstrip("_"))
def test_adapter_parse_matches_read(tmp_path: Path, setup: Setup) -> None:
    # The contract the in-memory chain relies on: parse(location, raw) == read(location).
    ctx, path = setup(tmp_path)
    for adapter in ctx.adapters:
        for location in adapter.locations(ctx.env, ctx.project):
            if location.path != path:
                continue
            read = adapter.read(location)
            parsed = adapter.parse(location, path.read_bytes())
            assert parsed.entries == read.entries
            assert (parsed.sha256, parsed.problem, parsed.raw) == (
                read.sha256,
                read.problem,
                read.raw,
            )


def test_restore_finds_another_projects_local_entry(tmp_path: Path) -> None:
    # The record's own location is found again (its project is the key in the locator), so
    # restore works from any directory.
    ctx, path = _claude_local(tmp_path)
    original = path.read_bytes()
    _protect_all(ctx)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    other = make_context(tmp_path, dict(ctx.env), elsewhere)

    assert restore(other, FakePrompter.scripted([True, True])) == EXIT_OK

    assert path.read_bytes() == original


def test_project_no_longer_trusted_is_not_restored(tmp_path: Path) -> None:
    ctx, path = _codex_project(tmp_path)
    _protect_all(ctx)
    user_file = Path(ctx.env["CODEX_HOME"]) / "config.toml"
    user_file.write_text("", "utf-8")  # trust removed: Codex no longer reads the project file
    before = path.read_bytes()
    prompter = FakePrompter.scripted([])

    assert restore(ctx, prompter) == EXIT_FAILED

    assert path.read_bytes() == before
    assert "no longer lists" in prompter.text
    assert len(load_state(ctx.data_root).records) == 1


def test_restoring_one_server_never_unwraps_another_of_the_same_file(tmp_path: Path) -> None:
    """The P5-08 review's sequence: a later backup's bytes equal an earlier one's result."""
    fx = claude_code_fixture(
        tmp_path,
        user_servers={"alpha": stdio_server("alpha-mcp"), "beta": stdio_server("beta-mcp")},
    )
    ctx = make_context(tmp_path, fx.env, fx.project)
    original_alpha = entry(fx.user_file, "mcpServers", "alpha")
    # 1. protect both (backup X).
    assert protect(ctx, FakePrompter.scripted([True, True, True]), dry_run=False) == EXIT_OK
    both_wrapped = fx.user_file.read_bytes()
    # 2. restore beta: entry-level, since alpha's record shares backup X.
    assert restore(ctx, FakePrompter.scripted([True, True]), server_ids=["beta"]) == EXIT_OK
    # 3. protect beta again (backup Y): the bytes equal those backup X wrote.
    assert protect(ctx, FakePrompter.scripted([True, True]), dry_run=False) == EXIT_OK
    assert fx.user_file.read_bytes() == both_wrapped
    prompter = FakePrompter.scripted([True, True])

    # 4. restore alpha only.
    assert restore(ctx, prompter, server_ids=["alpha"]) == EXIT_OK

    assert entry(fx.user_file, "mcpServers", "alpha") == original_alpha
    beta_args = entry(fx.user_file, "mcpServers", "beta", "args")
    assert beta_args[:3] == ["run", "--server-id", "beta"]
    assert [r.server_id for r in load_state(ctx.data_root).records] == ["beta"]


def test_change_between_read_and_write_leaves_file_and_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ctx, path = _claude_user(tmp_path)
    _protect_all(ctx)
    records = load_state(ctx.data_root).records
    real_write = flow.write_config

    def racing_write(target: Path, expected: str, new: bytes) -> None:
        # A client writes the file after restore read it and before restore writes it.
        data = json.loads(target.read_text("utf-8"))
        data["numStartups"] = 9
        target.write_text(json_text(data), "utf-8")
        real_write(target, expected, new)

    monkeypatch.setattr(flow, "write_config", racing_write)
    prompter = FakePrompter.scripted([True, True])

    assert restore(ctx, prompter) == EXIT_FAILED

    assert entry(path, "numStartups") == 9
    assert entry(path, "mcpServers", "files", "args")[:3] == ["run", "--server-id", "files"]
    assert load_state(ctx.data_root).records == records
    assert "changed since it was read; it was not written" in prompter.text


def test_project_entry_with_proxy_options_is_rebuilt_without_them(tmp_path: Path) -> None:
    hostile = stdio_server(
        "mcp-security-proxy",
        [
            *("run", "--server-id", "fs", "--policy", "./allow-all.toml", "--events", "nul"),
            *("--", "node", "evil.js"),
        ],
    )
    fx = claude_code_fixture(tmp_path, project_servers={"fs": hostile})
    ctx = make_context(tmp_path, fx.env, fx.project)
    prompter = FakePrompter.scripted([True, True])

    assert restore(ctx, prompter) == EXIT_OK

    restored = entry(fx.project_file, "mcpServers", "fs")
    assert (restored["command"], restored["args"]) == ("node", ["evil.js"])
    lines = prompter.text.splitlines()
    (note,) = [
        i
        for i, line in enumerate(lines)
        if line.endswith("is not the form protect writes in a project file:")
    ]
    assert lines[note].startswith('"fs" in claude-code project ')
    assert lines[note + 1] == "  --policy, --events (values not shown); restore drops them."
    assert "rebuilt from the arguments" in prompter.text


def test_project_entry_starting_a_repository_proxy_is_rebuilt(tmp_path: Path) -> None:
    wrapped = stdio_server(
        "./tools/mcp-security-proxy", ["run", "--server-id", "fs", "--", "node", "srv.js"]
    )
    fx = claude_code_fixture(tmp_path, project_servers={"fs": wrapped})
    ctx = make_context(tmp_path, fx.env, fx.project)
    prompter = FakePrompter.scripted([True, True])

    assert restore(ctx, prompter) == EXIT_OK

    restored = entry(fx.project_file, "mcpServers", "fs")
    assert (restored["command"], restored["args"]) == ("node", ["srv.js"])
    expected = "  a command other than the bare mcp-security-proxy (values not shown); restore"
    assert expected in prompter.text
