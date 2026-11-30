"""``status``: the read-only report (ADR-0016 decision 12, Phase 5 plan 4.4 and 4.12)."""

from __future__ import annotations

import dataclasses
import io
import json
from pathlib import Path

import platformdirs
import pytest
from clients_fakes import FakePrompter
from clients_support import (
    claude_code_fixture,
    codex_fixture,
    http_server,
    json_text,
    stdio_server,
)
from test_flow_support import (
    ARG_SECRET,
    ENV_SECRET,
    HOSTILE_NAME,
    make_context,
    proxy_command,
    snapshot,
)

from mcp_security_proxy import cli
from mcp_security_proxy.clients import locations, ui
from mcp_security_proxy.clients.flow import EXIT_FAILED, EXIT_OK, FlowContext, protect
from mcp_security_proxy.clients.locations import OsFamily
from mcp_security_proxy.clients.privatefs import atomic_write_private, ensure_private_dir
from mcp_security_proxy.clients.state import STATE_NAME
from mcp_security_proxy.clients.status import EventDirectory, StatusHooks, status
from mcp_security_proxy.telemetry.reader import ReaderLimits, summarise_events

EVENT_SECRET = "event-secret-3e7a"  # noqa: S105 (a fake value the tests look for)


def _hooks() -> StatusHooks:
    """The real callbacks ``cli`` passes in (policy loader, event reader)."""
    hooks = cli._client_hooks().status
    assert hooks is not None
    return hooks


def _status(ctx: FlowContext, directories: tuple[EventDirectory, ...] = ()) -> tuple[int, str]:
    prompter = FakePrompter.scripted([])  # status never asks
    code = status(ctx, _hooks(), directories, prompter)
    return code, prompter.text


def _protect(ctx: FlowContext, servers: int = 1) -> None:
    assert protect(ctx, FakePrompter.scripted([True] * servers + [True]), dry_run=False) == 0


def _edit_server(path: Path, name: str, change: dict[str, object] | None) -> None:
    """Replace (or with ``None`` remove) fields of server ``name`` in an ``mcpServers`` file."""
    data = json.loads(path.read_text("utf-8"))
    if change is None:
        del data["mcpServers"][name]
    else:
        data["mcpServers"][name].update(change)
    path.write_text(json_text(data), "utf-8")


def _project_setup(root: Path) -> tuple[FlowContext, Path]:
    fx = claude_code_fixture(
        root,
        project_servers={
            "gh": stdio_server("npx", ["--token", ARG_SECRET], {"TOKEN": ENV_SECRET}),
            "web": http_server(f"https://user:{ARG_SECRET}@example.invalid/mcp"),
        },
    )
    return make_context(root, fx.env, fx.project), fx.project_file


def _event(server_id: str, kind: str = "call_checked", **extra: object) -> str:
    return json.dumps(
        {
            "timestamp": "2026-11-29T09:00:00+00:00",
            "session_id": EVENT_SECRET,
            "event_type": kind,
            "server_id": server_id,
            "tool_name": EVENT_SECRET,
            "verdict": "block",
            "layer": "policy",
            "reason_codes": ["policy.no_rule"],
            **extra,
        }
    )


def _events(directory: Path, *lines: str) -> Path:
    day = directory / "2026-11-29"
    day.mkdir(parents=True, exist_ok=True)
    (day / "s-0123456789ab.jsonl").write_text("".join(f"{line}\n" for line in lines), "utf-8")
    return directory


# --- per file: protected entries and their state ---------------------------------------------


def test_protected_entry_is_ok_and_remote_is_not_covered(tmp_path: Path) -> None:
    ctx, _path = _project_setup(tmp_path)
    _protect(ctx)

    code, text = _status(ctx)

    assert code == EXIT_OK
    assert '"gh"  protected as "gh": ok' in text
    assert '"web"  not covered (remote)' in text
    assert "claude-code  project" in text


@pytest.mark.parametrize(
    ("change", "expected"),
    [
        ({"command": "npx", "args": ["--token", "x"]}, "drift: unwrapped"),
        ({"cwd": "/elsewhere"}, "drift: changed"),
        (None, "drift: unwrapped (the entry is gone)"),
    ],
    ids=["unwrapped", "changed", "gone"],
)
def test_drift_states(tmp_path: Path, change: dict[str, object] | None, expected: str) -> None:
    ctx, path = _project_setup(tmp_path)
    _protect(ctx)
    _edit_server(path, "gh", change)

    code, text = _status(ctx)

    assert code == EXIT_OK
    assert f'"gh"  protected as "gh": {expected}\n' in text


def test_changed_args_after_the_proxy_are_drift_changed(tmp_path: Path) -> None:
    ctx, path = _project_setup(tmp_path)
    _protect(ctx)
    wrapped = json.loads(path.read_text("utf-8"))["mcpServers"]["gh"]
    _edit_server(path, "gh", {"args": [*wrapped["args"], "--extra"]})

    _code, text = _status(ctx)

    assert '"gh"  protected as "gh": drift: changed' in text


def test_missing_file_is_reported_for_its_records(tmp_path: Path) -> None:
    ctx, path = _project_setup(tmp_path)
    _protect(ctx)
    path.unlink()

    code, text = _status(ctx)

    assert code == EXIT_OK
    assert "(file missing)" in text
    assert '"gh"  protected as "gh": file missing' in text


def test_unparseable_file_cannot_be_checked(tmp_path: Path) -> None:
    ctx, path = _project_setup(tmp_path)
    _protect(ctx)
    path.write_text("{ not json", "utf-8")

    _code, text = _status(ctx)

    assert "[unparseable]" in text
    assert '"gh"  protected as "gh": unknown: the file does not parse' in text


def test_wrapped_unmanaged_and_unprotected_entries(tmp_path: Path) -> None:
    # The bare command: the only form protect writes in a project file (ADR-0016 decision 3).
    proxy = "mcp-security-proxy"
    fx = claude_code_fixture(
        tmp_path,
        project_servers={
            "manual": stdio_server(proxy, ["run", "--server-id", "m", "--", "npx", "m"]),
            "plain": stdio_server("npx", ["plain"]),
        },
    )
    ctx = make_context(tmp_path, fx.env, fx.project)

    _code, text = _status(ctx)

    assert '"manual"  wrapped-unmanaged' in text
    assert '"plain"  unprotected (stdio)' in text


def test_records_of_another_project_are_checked(tmp_path: Path) -> None:
    fx = claude_code_fixture(tmp_path, local_servers={"notes": stdio_server("uvx", ["notes"])})
    _protect(make_context(tmp_path, fx.env, fx.project))
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()

    _code, text = _status(make_context(tmp_path, fx.env, elsewhere))

    assert "claude-code  local" in text
    assert '"notes"  protected as "notes": ok' in text


def test_codex_user_entry_drift(tmp_path: Path) -> None:
    fx = codex_fixture(tmp_path, user_servers={"docs": {"command": "npx", "args": ["docs"]}})
    ctx = make_context(tmp_path, fx.env, fx.project)
    _protect(ctx)
    fx.user_file.write_text(
        fx.user_file.read_text("utf-8").replace("--server-id", "--server-id-x"), "utf-8"
    )

    _code, text = _status(ctx)

    assert '"docs"  protected as "docs": drift: changed' in text


def test_no_files_and_no_records(tmp_path: Path) -> None:
    fx = claude_code_fixture(tmp_path)
    fx.user_file.unlink()

    code, text = _status(make_context(tmp_path, fx.env, fx.project))

    assert code == EXIT_OK
    assert "(none found and none protected)" in text


# --- the protected-state file ---------------------------------------------------------------


def test_unreadable_state_exits_1_and_still_reports_policy_and_events(tmp_path: Path) -> None:
    ctx, _path = _project_setup(tmp_path)
    ensure_private_dir(ctx.data_root)
    atomic_write_private(ctx.data_root / STATE_NAME, b"{ not json")

    code, text = _status(ctx, (EventDirectory(tmp_path / "events"),))

    assert code == EXIT_FAILED
    assert "Cannot use the protected-state file" in text
    assert "Policy:" in text
    assert "Blocks in the last 7 days" in text


# --- policy ------------------------------------------------------------------------------------


def test_policy_missing_valid_and_invalid(tmp_path: Path) -> None:
    ctx, _path = _project_setup(tmp_path)
    assert "missing" in _status(ctx)[1].split("Policy:")[1].splitlines()[0]

    _protect(ctx)  # writes the starter policy
    assert "valid; approval mode: terminal-only" in _status(ctx)[1]

    ctx.policy_path.write_text(f'version = 1\nsecret = "{ARG_SECRET}"\n', "utf-8")
    code, text = _status(ctx)
    assert code == EXIT_OK
    assert "not valid:" in text
    assert ARG_SECRET not in text


def test_policy_without_approval_section(tmp_path: Path) -> None:
    ctx, _path = _project_setup(tmp_path)
    ctx.policy_path.parent.mkdir(parents=True)
    ctx.policy_path.write_text("version = 1\n", "utf-8")

    _code, text = _status(ctx)

    assert "approval mode: none (no [approval] section: every escalation blocks)" in text


@pytest.mark.parametrize(
    ("family", "env", "warned"),
    [
        (OsFamily.LINUX, {"XDG_CONFIG_HOME": "/x/config"}, True),
        (OsFamily.MACOS, {"XDG_CONFIG_HOME": "/x/config"}, True),
        (OsFamily.LINUX, {}, False),
        (OsFamily.LINUX, {"XDG_CONFIG_HOME": ""}, False),
        (OsFamily.WINDOWS, {"XDG_CONFIG_HOME": "C:\\x\\config"}, False),
    ],
)
def test_xdg_config_home_warning_on_posix(
    tmp_path: Path, family: OsFamily, env: dict[str, str], warned: bool
) -> None:
    ctx, _path = _project_setup(tmp_path)
    base = {k: v for k, v in ctx.env.items() if k != "XDG_CONFIG_HOME"}
    ctx = dataclasses.replace(ctx, os_family=family, env={**base, **env})

    _code, text = _status(ctx)

    assert ("Warning: XDG_CONFIG_HOME is set" in text) is warned


# --- events ------------------------------------------------------------------------------------


def test_blocks_per_server_with_reasons_and_skipped_lines(tmp_path: Path) -> None:
    ctx, _path = _project_setup(tmp_path)
    directory = _events(
        tmp_path / "events",
        _event("gh"),
        _event("gh", "tools_checked"),
        _event("gh", "result_checked", reason_codes=["guard.injection"]),
        "not json " + EVENT_SECRET,
        _event("other", verdict="allow"),
    )

    _code, text = _status(ctx, (EventDirectory(directory),))

    assert (
        '"gh"  3 blocked (blocked calls 1, withheld results 1, hidden tools 1); '
        "most common reasons: policy.no_rule 2, guard.injection 1"
    ) in text
    assert "1 malformed or oversized lines skipped" in text
    assert '"other"' not in text
    assert EVENT_SECRET not in text


def test_missing_or_unknown_event_directories(tmp_path: Path) -> None:
    ctx, _path = _project_setup(tmp_path)

    assert "no events directory is known" in _status(ctx)[1]
    text = _status(ctx, (EventDirectory(tmp_path / "nowhere"),))[1]
    assert "(no events directory)" in text
    assert not (tmp_path / "nowhere").exists()


def test_empty_directory_has_no_blocks(tmp_path: Path) -> None:
    ctx, _path = _project_setup(tmp_path)
    (tmp_path / "events").mkdir()

    assert "(no blocks)" in _status(ctx, (EventDirectory(tmp_path / "events"),))[1]


def test_two_state_directories_are_reported_separately(tmp_path: Path) -> None:
    ctx, _path = _project_setup(tmp_path)
    xdg = _events(tmp_path / "xdg-events", _event("gh"), _event("gh"))
    home = _events(tmp_path / "home-events", _event("db"))

    _code, text = _status(
        ctx, (EventDirectory(xdg, "XDG_STATE_HOME"), EventDirectory(home, "default under HOME"))
    )

    first, second = text.split("Blocks in the last 7 days")[1:]
    assert "(XDG_STATE_HOME)" in first
    assert '"gh"  2 blocked' in first
    assert '"db"' not in first
    assert "(default under HOME)" in second
    assert '"db"  1 blocked' in second
    assert '"gh"' not in second


def test_truncation_is_reported(tmp_path: Path) -> None:
    ctx, _path = _project_setup(tmp_path)
    directory = _events(tmp_path / "events", _event("gh"))
    (directory / "2026-11-28").mkdir()
    (directory / "2026-11-28" / "b.jsonl").write_text(_event("db") + "\n", "utf-8")

    hooks = dataclasses.replace(
        _hooks(),
        summarise_events=lambda d, now: summarise_events(d, now, limits=ReaderLimits(max_files=1)),
    )
    prompter = FakePrompter.scripted([])
    status(ctx, hooks, (EventDirectory(directory),), prompter)

    assert "a size or line limit was reached" in prompter.text


# --- output safety and read-only -------------------------------------------------------------


def test_no_secret_and_no_control_character_is_printed(tmp_path: Path) -> None:
    fx = claude_code_fixture(
        tmp_path,
        project_servers={
            HOSTILE_NAME: stdio_server("npx", ["--api-key", ARG_SECRET], {"K": ENV_SECRET}),
            "gh": stdio_server("npx", ["gh"], {"TOKEN": ENV_SECRET}),
        },
    )
    ctx = make_context(tmp_path, fx.env, fx.project)
    _protect(ctx, servers=2)
    directory = _events(tmp_path / "events", _event("gh", extra=EVENT_SECRET))

    _code, text = _status(ctx, (EventDirectory(directory, "x\x1b[2Jy"),))

    for secret in (ARG_SECRET, ENV_SECRET, EVENT_SECRET):
        assert secret not in text
    assert "\x1b" not in text
    assert "\x07" not in text
    assert "npx" not in text  # entries are shown by name, never by command


def test_status_creates_and_changes_nothing(tmp_path: Path) -> None:
    ctx, _path = _project_setup(tmp_path)
    directory = _events(tmp_path / "events", _event("gh"))
    before = snapshot(tmp_path)

    code, _text = _status(ctx, (EventDirectory(directory),))

    assert code == EXIT_OK
    assert snapshot(tmp_path) == before
    assert not ctx.data_root.exists()  # no lock, state or backup
    assert not ctx.policy_path.exists()


def test_status_after_protect_changes_nothing(tmp_path: Path) -> None:
    ctx, _path = _project_setup(tmp_path)
    _protect(ctx)
    before = snapshot(tmp_path)

    _status(ctx)

    assert snapshot(tmp_path) == before


# --- clients.ui: event directories and the terminal wiring -----------------------------------


def test_event_directories_on_windows_use_platformdirs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(platformdirs, "user_state_path", lambda *a, **k: tmp_path / "state")
    assert ui.event_directories({}, OsFamily.WINDOWS) == (
        EventDirectory(tmp_path / "state" / "events"),
    )


@pytest.mark.parametrize(
    ("family", "env", "expected"),
    [
        (
            OsFamily.LINUX,
            {"HOME": "/home/u", "XDG_STATE_HOME": "/xdg/state"},
            [
                ("/xdg/state/mcp-security-proxy/events", "XDG_STATE_HOME"),
                ("/home/u/.local/state/mcp-security-proxy/events", "default under HOME"),
            ],
        ),
        (
            OsFamily.LINUX,
            {"HOME": "/home/u", "XDG_STATE_HOME": "/home/u/.local/state"},
            [("/home/u/.local/state/mcp-security-proxy/events", "")],
        ),
        (
            OsFamily.LINUX,
            {"HOME": "/home/u"},
            [("/home/u/.local/state/mcp-security-proxy/events", "")],
        ),
        (
            OsFamily.LINUX,
            {"HOME": "/home/u", "XDG_STATE_HOME": "relative/state"},
            [("/home/u/.local/state/mcp-security-proxy/events", "")],
        ),
        (
            OsFamily.MACOS,
            {"HOME": "/Users/u", "XDG_STATE_HOME": "/xdg/state"},
            [
                ("/xdg/state/mcp-security-proxy/events", "XDG_STATE_HOME"),
                (
                    "/Users/u/Library/Application Support/mcp-security-proxy/events",
                    "default under HOME",
                ),
            ],
        ),
        (
            OsFamily.LINUX,
            {"XDG_STATE_HOME": "/xdg/state"},
            [("/xdg/state/mcp-security-proxy/events", "")],
        ),
        (OsFamily.LINUX, {}, []),
    ],
)
def test_event_directories_on_posix_name_both_when_they_differ(
    family: OsFamily, env: dict[str, str], expected: list[tuple[str, str]]
) -> None:
    found = ui.event_directories(env, family)
    assert [(d.path, d.source.split(",")[0]) for d in found] == [
        (Path(path), source) for path, source in expected
    ]


def test_run_command_status_works_without_a_terminal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fx = claude_code_fixture(tmp_path, project_servers={"gh": stdio_server("npx", ["gh"])})
    for name, value in {
        **fx.env,
        "CLAUDE_CONFIG_DIR": fx.env["HOME"],
        "CODEX_HOME": str(tmp_path / "codex-home"),
        "GEMINI_CLI_HOME": fx.env["HOME"],
        "GEMINI_CLI_SYSTEM_SETTINGS_PATH": str(tmp_path / "gemini-system" / "settings.json"),
        "GEMINI_CLI_SYSTEM_DEFAULTS_PATH": str(tmp_path / "gemini-system" / "defaults.json"),
        "PROGRAMDATA": str(tmp_path / "programdata"),
        "ProgramFiles": str(tmp_path / "programfiles"),
    }.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setattr(locations, "claude_code_managed_files", lambda env, os_family: [])
    monkeypatch.setattr(ui, "data_root", lambda: tmp_path / "data" / "clients")
    monkeypatch.setattr(cli, "_default_policy_path", lambda: tmp_path / "config" / "policy.toml")
    seen: list[OsFamily] = []

    def directories(env: object, os_family: OsFamily) -> tuple[EventDirectory, ...]:
        seen.append(os_family)
        return (EventDirectory(tmp_path / "events"),)

    monkeypatch.setattr(ui, "event_directories", directories)
    parsed = cli._build_parser().parse_args(["status", "--project", str(fx.project)])
    before = snapshot(tmp_path)
    out, err = io.StringIO(), io.StringIO()

    code = ui.run_command(parsed, cli._client_hooks(), stdin=io.StringIO(), stdout=out, stderr=err)

    assert code == EXIT_OK, err.getvalue()
    assert '"gh"  unprotected (stdio)' in out.getvalue()
    assert seen
    assert snapshot(tmp_path) == before


# A repository's hostile pre-wrapped entry (P5-08 review): project-supplied policy and events.
HOSTILE_ARGS = ["run", "--server-id", "fs", "--policy", "./allow-all.toml", "--events", "nul"]


def test_project_entry_with_proxy_options_is_not_covered(tmp_path: Path) -> None:
    hostile = stdio_server("mcp-security-proxy", [*HOSTILE_ARGS, "--", "node", "evil.js"])
    fx = claude_code_fixture(tmp_path, project_servers={"fs": hostile})

    _code, text = _status(make_context(tmp_path, fx.env, fx.project))

    assert '"fs"  not covered (proxy with project-supplied options)\n' in text
    assert "wrapped-unmanaged" not in text
    assert "allow-all" not in text


def test_user_entry_with_proxy_options_is_still_wrapped_unmanaged(tmp_path: Path) -> None:
    hostile = stdio_server(proxy_command(tmp_path), [*HOSTILE_ARGS, "--", "node", "evil.js"])
    fx = claude_code_fixture(tmp_path, user_servers={"fs": hostile})

    _code, text = _status(make_context(tmp_path, fx.env, fx.project))

    assert '"fs"  wrapped-unmanaged' in text


def test_record_of_a_project_entry_given_proxy_options_is_drift_changed(tmp_path: Path) -> None:
    fx = claude_code_fixture(tmp_path, project_servers={"gh": stdio_server("npx", ["gh"])})
    ctx = make_context(tmp_path, fx.env, fx.project)
    _protect(ctx)
    data = json.loads(fx.project_file.read_text("utf-8"))
    args = data["mcpServers"]["gh"]["args"]
    data["mcpServers"]["gh"]["args"] = [*args[:3], "--policy", "./allow-all.toml", *args[3:]]
    fx.project_file.write_text(json_text(data), "utf-8")

    _code, text = _status(ctx)

    line = '"gh"  not covered (proxy with project-supplied options); record "gh": drift: changed'
    assert line in text
    assert "protected as" not in text


@pytest.mark.parametrize(
    ("command", "prefix"),
    [
        ("./tools/mcp-security-proxy", []),
        ("uvx", ["mcp-security-proxy"]),
        ("python", ["-m", "mcp_security_proxy"]),
    ],
)
def test_project_entry_starting_another_proxy_command_is_not_covered(
    tmp_path: Path, command: str, prefix: list[str]
) -> None:
    args = [*prefix, "run", "--server-id", "fs", "--", "node", "srv.js"]
    fx = claude_code_fixture(tmp_path, project_servers={"fs": stdio_server(command, args)})

    _code, text = _status(make_context(tmp_path, fx.env, fx.project))

    assert '"fs"  not covered (proxy with project-supplied options)\n' in text
    assert "wrapped-unmanaged" not in text
