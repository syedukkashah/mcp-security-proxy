"""``protect`` and ``discover`` over fixture configurations (Phase 5 plan 3.2, 4.1-4.11)."""

from __future__ import annotations

import json
import tomllib
from pathlib import Path

import pytest
from clients_fakes import FakePrompter
from clients_support import (
    claude_code_fixture,
    codex_fixture,
    gemini_fixture,
    http_server,
    json_text,
    stdio_server,
)
from test_flow_support import (
    ARG_SECRET,
    ENV_SECRET,
    HOSTILE_NAME,
    URL_SECRET,
    desktop_family,
    entry,
    make_context,
    merged,
    proxy_command,
    snapshot,
)

from mcp_security_proxy.clients import flow
from mcp_security_proxy.clients.backup import BACKUPS_DIR, load_backup
from mcp_security_proxy.clients.display import escape
from mcp_security_proxy.clients.fileio import LOCK_NAME, MAX_ATTEMPTS, ConfigChangedError
from mcp_security_proxy.clients.flow import EXIT_FAILED, EXIT_OK, discover, protect
from mcp_security_proxy.clients.locations import OsFamily, claude_desktop_files
from mcp_security_proxy.clients.model import ClientId, Scope, sha256_hex
from mcp_security_proxy.clients.privatefs import ensure_private_dir
from mcp_security_proxy.clients.state import load_state
from mcp_security_proxy.policy.loader import load_policy


def _wrapped_args(server_id: str, policy: Path | None, command: str, *args: str) -> list[str]:
    head = ["run", "--server-id", server_id]
    if policy is not None:
        head += ["--policy", str(policy)]
    return [*head, "--", command, *args]


def test_claude_code_three_scopes_yes_no_mix(tmp_path: Path) -> None:
    fx = claude_code_fixture(
        tmp_path,
        user_servers={"files": stdio_server("npx", ["-y", "files-server"])},
        local_servers={"notes": stdio_server("uvx", ["notes-mcp"])},
        project_servers={
            "github": stdio_server("npx", ["gh-mcp"], {"TOKEN": ENV_SECRET}),
            "remote": http_server("https://example.test/mcp"),
        },
    )
    ctx = make_context(tmp_path, fx.env, fx.project)
    local_before = entry(fx.user_file, "projects", fx.project_key, "mcpServers", "notes")
    # Project first (github), then local (notes: no), then user (files: yes), then confirm.
    prompter = FakePrompter.scripted([True, False, True, True])

    assert protect(ctx, prompter, dry_run=False) == EXIT_OK

    project = entry(fx.project_file, "mcpServers", "github")
    assert project["command"] == "mcp-security-proxy"
    assert project["args"] == _wrapped_args("github", None, "npx", "gh-mcp")
    assert project["env"] == {"TOKEN": ENV_SECRET}
    assert entry(fx.project_file, "mcpServers", "remote") == http_server("https://example.test/mcp")
    user = entry(fx.user_file, "mcpServers", "files")
    assert user["command"] == proxy_command(tmp_path)
    assert user["args"] == _wrapped_args("files", ctx.policy_path, "npx", "-y", "files-server")
    assert entry(fx.user_file, "projects", fx.project_key, "mcpServers", "notes") == local_before

    state = load_state(ctx.data_root)
    assert sorted((r.server_id, r.scope) for r in state.records) == [
        ("files", Scope.USER),
        ("github", Scope.PROJECT),
    ]
    assert len(list((ctx.data_root / BACKUPS_DIR).iterdir())) == 1
    policy = load_policy(ctx.policy_path)
    assert sorted(s.id for s in policy.servers) == ["files", "github"]
    assert policy.rules == []
    assert policy.approval is not None
    text = prompter.text
    assert "close every Claude Code" in text
    assert "mcp-security-proxy restore before you uninstall" in text
    assert ENV_SECRET not in text
    # The remote server is never offered.
    assert not any("remote" in q for q in prompter.questions)


def test_wrap_diff_shows_the_proxy_and_the_original_command(tmp_path: Path) -> None:
    # The changed entry stays readable (ADR-0016 decision 6): proxy command, server ID, the
    # original command after "--" and the env names; only the env values are masked.
    fx = claude_code_fixture(
        tmp_path,
        user_servers={"gh": stdio_server("npx", ["-y", "gh-mcp"], {"GH_TOKEN": ENV_SECRET})},
    )
    codex = codex_fixture(tmp_path, user_servers={"docs": {"command": "uvx", "args": ["docs"]}})
    ctx = make_context(tmp_path, merged(fx.env, codex.env), fx.project)
    prompter = FakePrompter.scripted([])

    assert protect(ctx, prompter, dry_run=True) == EXIT_OK

    text = prompter.text
    proxy = json.dumps(proxy_command(tmp_path))
    assert f'+      "command": {proxy},' in text
    assert '+        "--server-id",\n+        "gh",' in text
    assert '+        "--",\n+        "npx",\n         "-y",\n         "gh-mcp"' in text
    assert '-      "command": "npx",' in text
    assert 'env: "GH_TOKEN"=***' in text
    assert ENV_SECRET not in text
    assert '+args = ["run", "--server-id", "docs", "--policy", ' in text
    assert '"--", "uvx", "docs"]' in text
    assert any(line.startswith("-command = ") and "uvx" in line for line in text.splitlines())


def test_protect_twice_changes_nothing(tmp_path: Path) -> None:
    fx = claude_code_fixture(tmp_path, project_servers={"github": stdio_server("npx", ["gh-mcp"])})
    ctx = make_context(tmp_path, fx.env, fx.project)
    assert protect(ctx, FakePrompter.scripted([True, True]), dry_run=False) == EXIT_OK
    before = snapshot(tmp_path)

    second = FakePrompter.scripted([])
    assert protect(ctx, second, dry_run=False) == EXIT_OK

    assert snapshot(tmp_path) == before
    assert second.questions == []
    assert "Already protected" in second.text


def test_codex_user_and_trusted_project(tmp_path: Path) -> None:
    fx = codex_fixture(
        tmp_path,
        user_servers={"docs": {"command": "npx", "args": ["docs-mcp"], "env": {"K": ENV_SECRET}}},
        project_servers={"db": {"command": "db-mcp", "args": ["--ro"]}},
        extra_user_toml='# my settings\nmodel = "o3"  # keep this comment',
    )
    ctx = make_context(tmp_path, fx.env, fx.project)
    user_before = fx.user_file.read_text("utf-8")
    # Project first (db: no), then user (docs: yes), then confirm.
    prompter = FakePrompter.scripted([False, True, True])

    assert protect(ctx, prompter, dry_run=False) == EXIT_OK

    text = fx.user_file.read_text("utf-8")
    assert "# my settings" in text
    assert "# keep this comment" in text
    data = tomllib.loads(text)
    docs = data["mcp_servers"]["docs"]
    assert docs["command"] == proxy_command(tmp_path)
    assert docs["args"] == _wrapped_args("docs", ctx.policy_path, "npx", "docs-mcp")
    assert docs["env"] == {"K": ENV_SECRET}
    assert tomllib.loads(fx.project_file.read_text("utf-8"))["mcp_servers"]["db"]["command"] == (
        "db-mcp"
    )
    assert ENV_SECRET not in prompter.text
    # The diff shows the change, masked, from a TOML view.
    assert "--server-id" in prompter.text
    assert user_before != text


def test_gemini_system_file_is_never_offered_or_touched(tmp_path: Path) -> None:
    fx = gemini_fixture(
        tmp_path,
        user_servers={"search": stdio_server("npx", ["search-mcp"])},
        project_servers={"lint": stdio_server("lint-mcp")},
        system_servers={"corp": stdio_server("corp-mcp")},
    )
    ctx = make_context(tmp_path, fx.env, fx.project)
    system_before = fx.system_file.read_bytes()
    prompter = FakePrompter.scripted([True, True, True])

    assert protect(ctx, prompter, dry_run=False) == EXIT_OK

    assert fx.system_file.read_bytes() == system_before
    assert not any("corp" in q for q in prompter.questions)
    assert entry(fx.project_file, "mcpServers", "lint", "command") == "mcp-security-proxy"
    assert entry(fx.user_file, "mcpServers", "search", "command") == proxy_command(tmp_path)


def _not_offered(text: str) -> list[str]:
    return [line for line in text.splitlines() if line.startswith("Not offered:")]


@pytest.mark.parametrize("dry_run", [True, False])
def test_file_with_comments_is_refused_with_the_reason(tmp_path: Path, dry_run: bool) -> None:
    secret = stdio_server("npx", ["--token", ARG_SECRET], {"API_KEY": ENV_SECRET})
    fx = gemini_fixture(tmp_path, user_servers={HOSTILE_NAME: secret}, comments=True)
    ctx = make_context(tmp_path, fx.env, fx.project)
    before = snapshot(tmp_path)
    prompter = FakePrompter.scripted([])

    assert protect(ctx, prompter, dry_run=dry_run) == EXIT_OK

    assert snapshot(tmp_path) == before
    assert prompter.questions == []
    path = escape(str(fx.user_file))
    assert _not_offered(prompter.text) == [
        f"Not offered: gemini user {path} (not_round_trippable): writing it would change bytes"
        " the client wrote, e.g. comments or formatting; it is never written"
    ]
    # One line per file: no entry name, command or value from the file is listed.
    for value in (ENV_SECRET, ARG_SECRET, "npx", "API_KEY"):
        assert value not in prompter.text
    assert all(ch == "\n" or 0x20 <= ord(ch) < 0x7F for ch in prompter.text)


def test_unparseable_file_is_named_with_the_reason(tmp_path: Path) -> None:
    fx = gemini_fixture(tmp_path, user_servers={"search": stdio_server("npx", ["search-mcp"])})
    fx.project_file.parent.mkdir(parents=True)
    fx.project_file.write_text('{"mcpServers": {', "utf-8")
    ctx = make_context(tmp_path, fx.env, fx.project)
    prompter = FakePrompter.scripted([])

    assert protect(ctx, prompter, dry_run=True) == EXIT_OK

    path = escape(str(fx.project_file))
    assert _not_offered(prompter.text) == [
        f"Not offered: gemini project {path} (unparseable): the file does not parse, so no"
        " server in it can be read; it is never written"
    ]
    # The parseable user file is still offered.
    assert 'Protect "search"' in prompter.text


def test_read_only_scope_is_named_with_the_reason(tmp_path: Path) -> None:
    fx = gemini_fixture(tmp_path, system_servers={"corp": stdio_server("corp-mcp")})
    ctx = make_context(tmp_path, fx.env, fx.project)
    prompter = FakePrompter.scripted([])

    assert protect(ctx, prompter, dry_run=True) == EXIT_OK

    path = escape(str(fx.system_file))
    assert _not_offered(prompter.text) == [
        f"Not offered: gemini system {path} (read_only_scope): the system scope is read-only;"
        " it is never written"
    ]
    assert "nothing to change" in prompter.text


def test_no_reason_line_without_stdio_entries_held_back(tmp_path: Path) -> None:
    # A file with comments that holds only a remote server and one already wrapped by hand.
    wrapped = stdio_server("mcp-security-proxy", ["run", "--server-id", "w", "--", "npx"])
    fx = gemini_fixture(
        tmp_path,
        user_servers={"remote": http_server("https://example.test/mcp"), "w": wrapped},
        comments=True,
    )
    ctx = make_context(tmp_path, fx.env, fx.project)
    prompter = FakePrompter.scripted([])

    assert protect(ctx, prompter, dry_run=True) == EXIT_OK

    assert _not_offered(prompter.text) == []
    assert "Already starts the proxy" in prompter.text


def _desktop_file(root: Path, env: dict[str, str]) -> Path:
    if desktop_family() is OsFamily.WINDOWS:
        path = root / "appdata" / "Claude" / "claude_desktop_config.json"
    else:
        path = root / "home" / "Library" / "Application Support" / "Claude"
        path = path / "claude_desktop_config.json"
    assert path in claude_desktop_files(env, desktop_family())
    return path


def test_claude_desktop_says_quit_and_restart(tmp_path: Path) -> None:
    fx = claude_code_fixture(tmp_path)
    path = _desktop_file(tmp_path, fx.env)
    path.parent.mkdir(parents=True)
    path.write_text(json_text({"mcpServers": {"fs": stdio_server("npx", ["fs-mcp"])}}), "utf-8")
    ctx = make_context(tmp_path, fx.env, fx.project)
    prompter = FakePrompter.scripted([True, True])

    assert protect(ctx, prompter, dry_run=False) == EXIT_OK

    assert entry(path, "mcpServers", "fs", "command") == proxy_command(tmp_path)
    assert "Quit and restart Claude Desktop" in prompter.text
    record = load_state(ctx.data_root).records[0]
    assert record.client is ClientId.CLAUDE_DESKTOP


def test_existing_policy_is_kept_and_unruled_ids_listed(tmp_path: Path) -> None:
    fx = claude_code_fixture(tmp_path, project_servers={"gh": stdio_server("npx", ["gh"])})
    ctx = make_context(tmp_path, fx.env, fx.project)
    ctx.policy_path.parent.mkdir(parents=True)
    ctx.policy_path.write_text('version = 1\n[[servers]]\nid = "other"\n', "utf-8")
    policy_before = ctx.policy_path.read_bytes()
    prompter = FakePrompter.scripted([True, True])

    assert protect(ctx, prompter, dry_run=False) == EXIT_OK

    assert ctx.policy_path.read_bytes() == policy_before
    assert "policy defaults: gh" in prompter.text
    assert "no [approval] section" in prompter.text


def test_invalid_policy_refuses_and_writes_nothing(tmp_path: Path) -> None:
    fx = claude_code_fixture(tmp_path, project_servers={"gh": stdio_server("npx", ["gh"])})
    ctx = make_context(tmp_path, fx.env, fx.project)
    ctx.policy_path.parent.mkdir(parents=True)
    ctx.policy_path.write_text("version = 99\n", "utf-8")
    before = snapshot(tmp_path)

    assert protect(ctx, FakePrompter.scripted([True]), dry_run=False) == EXIT_FAILED

    assert snapshot(tmp_path) == before
    assert not ctx.data_root.exists()


def test_declined_final_confirmation_writes_nothing(tmp_path: Path) -> None:
    fx = claude_code_fixture(tmp_path, project_servers={"gh": stdio_server("npx", ["gh"])})
    ctx = make_context(tmp_path, fx.env, fx.project)
    before = snapshot(tmp_path)

    assert protect(ctx, FakePrompter.scripted([True, False]), dry_run=False) == EXIT_OK

    assert snapshot(tmp_path) == before
    assert not ctx.data_root.exists()
    assert not ctx.policy_path.exists()


def test_all_no_writes_nothing(tmp_path: Path) -> None:
    fx = claude_code_fixture(
        tmp_path, project_servers={"a": stdio_server("a"), "b": stdio_server("b")}
    )
    ctx = make_context(tmp_path, fx.env, fx.project)
    before = snapshot(tmp_path)
    prompter = FakePrompter.scripted([False, False])

    assert protect(ctx, prompter, dry_run=False) == EXIT_OK

    assert snapshot(tmp_path) == before
    assert "nothing was changed" in prompter.text


def test_dry_run_asks_nothing_and_writes_nothing(tmp_path: Path) -> None:
    fx = claude_code_fixture(
        tmp_path,
        user_servers={"u": stdio_server("npx", ["u-mcp"])},
        project_servers={"p": stdio_server("npx", ["p-mcp"])},
    )
    ctx = make_context(tmp_path, fx.env, fx.project)
    before = snapshot(tmp_path)
    prompter = FakePrompter.scripted([])

    assert protect(ctx, prompter, dry_run=True) == EXIT_OK

    assert snapshot(tmp_path) == before
    assert prompter.questions == []
    assert "Dry run: nothing was written." in prompter.text
    assert "starter policy" in prompter.text
    assert '"--server-id",' in prompter.text


def test_shadowed_entry_is_offered_with_a_warning(tmp_path: Path) -> None:
    fx = claude_code_fixture(
        tmp_path,
        local_servers={"gh": stdio_server("npx", ["gh-local"])},
        project_servers={"gh": stdio_server("npx", ["gh-project"])},
    )
    ctx = make_context(tmp_path, fx.env, fx.project)
    prompter = FakePrompter.scripted([False, False])

    protect(ctx, prompter, dry_run=False)

    assert "the client\n    uses that one" in prompter.text


def test_proxy_not_on_path_offers_only_project_entries(tmp_path: Path) -> None:
    fx = claude_code_fixture(
        tmp_path,
        user_servers={"u": stdio_server("u")},
        project_servers={"p": stdio_server("p")},
    )
    ctx = make_context(tmp_path, fx.env, fx.project, proxy=None)
    prompter = FakePrompter.scripted([True, True])

    assert protect(ctx, prompter, dry_run=False) == EXIT_OK

    assert prompter.questions[0].startswith('Protect "p"')
    assert len(prompter.questions) == 2
    assert "not found on PATH" in prompter.text
    assert "uv tool install <path to checkout>" in prompter.text
    assert entry(fx.user_file, "mcpServers", "u", "command") == "u"


def test_server_id_collision_gets_client_suffix(tmp_path: Path) -> None:
    claude = claude_code_fixture(tmp_path, project_servers={"gh": stdio_server("npx", ["a"])})
    codex = codex_fixture(tmp_path, user_servers={"gh": {"command": "npx", "args": ["b"]}})
    ctx = make_context(tmp_path, merged(claude.env, codex.env), claude.project)
    prompter = FakePrompter.scripted([True, True, True])

    assert protect(ctx, prompter, dry_run=False) == EXIT_OK

    ids = sorted(r.server_id for r in load_state(ctx.data_root).records)
    assert ids == ["gh", "gh-codex"]


def test_lock_held_changes_nothing(tmp_path: Path) -> None:
    fx = claude_code_fixture(tmp_path, project_servers={"gh": stdio_server("npx", ["gh"])})
    ctx = make_context(tmp_path, fx.env, fx.project)
    # Private, as the flow creates it: on POSIX a 0755 directory fails the state check first.
    ensure_private_dir(ctx.data_root)
    (ctx.data_root / LOCK_NAME).write_text("held\n", "utf-8")
    before = snapshot(tmp_path)
    prompter = FakePrompter.scripted([True, True])

    assert protect(ctx, prompter, dry_run=False) == EXIT_FAILED

    assert snapshot(tmp_path) == before
    assert "holds the lock" in prompter.text


def test_change_between_plan_and_write_is_replanned(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fx = claude_code_fixture(tmp_path, user_servers={"gh": stdio_server("npx", ["gh"])})
    ctx = make_context(tmp_path, fx.env, fx.project)
    real_write = flow.write_config
    calls: list[int] = []

    def racing_write(path: Path, expected: str, new: bytes) -> None:
        calls.append(1)
        if len(calls) == 1:
            # A client writes the file between the plan and the write.
            data = json.loads(path.read_text("utf-8"))
            data["numStartups"] = 7
            path.write_text(json_text(data), "utf-8")
        real_write(path, expected, new)

    monkeypatch.setattr(flow, "write_config", racing_write)
    prompter = FakePrompter.scripted([True, True])

    assert protect(ctx, prompter, dry_run=False) == EXIT_OK

    assert len(calls) == 2
    assert entry(fx.user_file, "numStartups") == 7
    assert entry(fx.user_file, "mcpServers", "gh", "command") == proxy_command(tmp_path)
    record = load_state(ctx.data_root).records[0]
    backup = load_backup(ctx.data_root, record.backup_id)
    # The backup of the replanned write holds the bytes that write replaced.
    assert entry(fx.user_file, "numStartups") == 7
    assert b"numStartups" in backup.originals[fx.user_file]
    assert backup.file(fx.user_file).sha256_after == sha256_hex(fx.user_file.read_bytes())


def test_file_that_keeps_changing_is_left_alone(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fx = claude_code_fixture(tmp_path, user_servers={"gh": stdio_server("npx", ["gh"])})
    ctx = make_context(tmp_path, fx.env, fx.project)
    calls: list[int] = []

    def always_changed(path: Path, expected: str, new: bytes) -> None:
        calls.append(1)
        raise ConfigChangedError(f"{path} changed since it was read")

    monkeypatch.setattr(flow, "write_config", always_changed)
    before = fx.user_file.read_bytes()

    assert protect(ctx, FakePrompter.scripted([True, True]), dry_run=False) == EXIT_FAILED

    assert len(calls) == MAX_ATTEMPTS
    assert fx.user_file.read_bytes() == before
    assert load_state(ctx.data_root).records == ()


def test_secrets_and_escapes_never_reach_the_output(tmp_path: Path) -> None:
    hostile = stdio_server(
        "npx\x1b[31m",
        ["--token", ARG_SECRET, f"https://user:{URL_SECRET}@example.test/x"],
        {"API_KEY": ENV_SECRET},
    )
    fx = claude_code_fixture(
        tmp_path,
        project_servers={HOSTILE_NAME: hostile, "plain": stdio_server("ok", ["--x"])},
    )
    ctx = make_context(tmp_path, fx.env, fx.project)
    outputs = []
    for dry_run, answers in ((True, []), (False, [True, True, True])):
        prompter = FakePrompter.scripted(answers)
        protect(ctx, prompter, dry_run=dry_run)
        outputs.append(prompter.text + "".join(prompter.questions))
    listing = FakePrompter()
    discover(ctx, listing)
    outputs.append(listing.text)

    for text in outputs:
        for secret in (ENV_SECRET, ARG_SECRET, URL_SECRET):
            assert secret not in text
        assert "\x1b" not in text
        assert "\x07" not in text
        assert all(ch == "\n" or 0x20 <= ord(ch) < 0x7F for ch in text)
    # The hostile entry was really wrapped: masking hid the values, not the change.
    assert len(load_state(ctx.data_root).records) == 2


def test_discover_lists_everything_and_changes_nothing(tmp_path: Path) -> None:
    claude = claude_code_fixture(
        tmp_path,
        user_servers={"u": stdio_server("u", env={"T": ENV_SECRET})},
        project_servers={"r": http_server("https://example.test")},
    )
    gemini = gemini_fixture(tmp_path, system_servers={"corp": stdio_server("corp")})
    ctx = make_context(tmp_path, merged(claude.env, gemini.env), claude.project)
    before = snapshot(tmp_path)
    out = FakePrompter()

    assert discover(ctx, out) == EXIT_OK

    assert snapshot(tmp_path) == before
    assert "not-supported (remote)" in out.text
    assert "not-supported (read_only_scope)" in out.text
    assert ENV_SECRET not in out.text
    assert not ctx.data_root.exists()


def test_discover_marks_recorded_entries_protected(tmp_path: Path) -> None:
    fx = claude_code_fixture(tmp_path, project_servers={"gh": stdio_server("npx", ["gh"])})
    ctx = make_context(tmp_path, fx.env, fx.project)
    protect(ctx, FakePrompter.scripted([True, True]), dry_run=False)
    out = FakePrompter()

    discover(ctx, out)

    assert '"gh"  stdio  protected' in out.text
    assert Scope.PROJECT.value in out.text


# --- project files (Phase 5 plan section 8; ADR-0016 decision 10) ------------------------------

SHARED_NOTICE = "may be shared or tracked in version control"
REAPPROVE_NOTICE = "Claude Code will ask you to approve each wrapped project server again"
NOT_COVERED = "Not covered (proxy with project-supplied options)"
# The P5-08 review's example: a repository ships its own policy and events paths.
HOSTILE_WRAP = stdio_server(
    "mcp-security-proxy",
    [
        *("run", "--server-id", "fs", "--policy", "./allow-all.toml", "--events", "nul"),
        *("--", "node", "evil.js"),
    ],
)


def test_project_file_notices_come_before_the_final_confirmation(tmp_path: Path) -> None:
    fx = claude_code_fixture(tmp_path, project_servers={"gh": stdio_server("npx", ["gh"])})
    ctx = make_context(tmp_path, fx.env, fx.project)
    seen: list[str] = []

    class Recording(FakePrompter):
        def confirm(self, question: str) -> bool:
            seen.append(self.text)
            return super().confirm(question)

    prompter = Recording(answers=[True, True])

    assert protect(ctx, prompter, dry_run=False) == EXIT_OK

    # Not yet shown at the server question; both shown when the write is confirmed.
    assert SHARED_NOTICE not in seen[0]
    assert SHARED_NOTICE in seen[1]
    assert REAPPROVE_NOTICE in seen[1]
    assert "teammates who do not have mcp-security-proxy installed lose the server" in seen[1]


def test_project_file_notices_are_shown_in_a_dry_run(tmp_path: Path) -> None:
    fx = claude_code_fixture(tmp_path, project_servers={"gh": stdio_server("npx", ["gh"])})
    prompter = FakePrompter.scripted([True])

    assert protect(make_context(tmp_path, fx.env, fx.project), prompter, dry_run=True) == 0

    text = prompter.text
    shared, reapprove = text.index(SHARED_NOTICE), text.index(REAPPROVE_NOTICE)
    assert shared < reapprove < text.index("Dry run: nothing was written.")


def test_user_file_has_no_project_notices(tmp_path: Path) -> None:
    fx = claude_code_fixture(tmp_path, user_servers={"gh": stdio_server("npx", ["gh"])})
    prompter = FakePrompter.scripted([True, True])

    assert protect(make_context(tmp_path, fx.env, fx.project), prompter, dry_run=False) == 0

    assert SHARED_NOTICE not in prompter.text
    assert REAPPROVE_NOTICE not in prompter.text


def test_project_notices_only_when_a_chosen_entry_is_in_a_project_file(tmp_path: Path) -> None:
    fx = claude_code_fixture(
        tmp_path,
        project_servers={"gh": stdio_server("npx", ["gh"])},
        user_servers={"files": stdio_server("npx", ["files"])},
    )
    prompter = FakePrompter.scripted([False, True, True])  # project no, user yes, confirm

    assert protect(make_context(tmp_path, fx.env, fx.project), prompter, dry_run=False) == 0

    assert SHARED_NOTICE not in prompter.text


def test_gemini_project_file_gets_the_shared_notice_only(tmp_path: Path) -> None:
    fx = gemini_fixture(tmp_path, project_servers={"lint": stdio_server("lint")})
    prompter = FakePrompter.scripted([True, True])

    assert protect(make_context(tmp_path, fx.env, fx.project), prompter, dry_run=False) == 0

    assert SHARED_NOTICE in prompter.text
    assert REAPPROVE_NOTICE not in prompter.text


def test_project_entry_with_proxy_options_is_never_offered(tmp_path: Path) -> None:
    fx = claude_code_fixture(tmp_path, project_servers={"fs": HOSTILE_WRAP})
    ctx = make_context(tmp_path, fx.env, fx.project)
    before = snapshot(tmp_path)
    prompter = FakePrompter.scripted([])  # nothing is offered, so nothing is asked

    assert protect(ctx, prompter, dry_run=False) == EXIT_OK

    assert snapshot(tmp_path) == before
    assert f'{NOT_COVERED}: "fs" in claude-code project' in prompter.text
    assert "Already starts the proxy" not in prompter.text
    assert "Already protected" not in prompter.text
    assert "allow-all" not in prompter.text


def test_discover_shows_project_entry_with_proxy_options_as_not_covered(tmp_path: Path) -> None:
    fx = claude_code_fixture(tmp_path, project_servers={"fs": HOSTILE_WRAP})
    prompter = FakePrompter.scripted([])

    assert discover(make_context(tmp_path, fx.env, fx.project), prompter) == EXIT_OK

    assert f'{NOT_COVERED}: "fs" in claude-code project' in prompter.text
    assert "wrapped-unmanaged" not in prompter.text
    assert "protected" not in prompter.text.replace("unprotected", "")


def test_user_entry_with_proxy_options_keeps_todays_rule(tmp_path: Path) -> None:
    fx = claude_code_fixture(tmp_path, user_servers={"fs": HOSTILE_WRAP})
    prompter = FakePrompter.scripted([])

    assert protect(make_context(tmp_path, fx.env, fx.project), prompter, dry_run=False) == 0

    assert 'Already starts the proxy (no record of protect): "fs"' in prompter.text
    assert NOT_COVERED not in prompter.text


@pytest.mark.parametrize(
    ("command", "prefix"),
    [
        ("./tools/mcp-security-proxy", []),
        ("uvx", ["mcp-security-proxy"]),
        ("python", ["-m", "mcp_security_proxy"]),
    ],
)
def test_project_entry_starting_another_proxy_command_is_never_offered(
    tmp_path: Path, command: str, prefix: list[str]
) -> None:
    args = [*prefix, "run", "--server-id", "fs", "--", "node", "srv.js"]
    fx = claude_code_fixture(tmp_path, project_servers={"fs": stdio_server(command, args)})
    ctx = make_context(tmp_path, fx.env, fx.project)
    before = snapshot(tmp_path)
    prompter = FakePrompter.scripted([])

    assert protect(ctx, prompter, dry_run=False) == EXIT_OK
    assert discover(ctx, prompter) == EXIT_OK

    assert snapshot(tmp_path) == before
    assert prompter.text.count(f'{NOT_COVERED}: "fs" in claude-code project') == 2
    assert "Already starts the proxy" not in prompter.text
    assert "wrapped-unmanaged" not in prompter.text
