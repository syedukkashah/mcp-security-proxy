"""Config locations come from the injected environment only (ADR-0016, decision 2)."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest
from clients_support import (
    claude_code_fixture,
    codex_fixture,
    gemini_fixture,
    isolated_environment,
    stdio_server,
)

from mcp_security_proxy.clients import locations as loc
from mcp_security_proxy.clients.claude_code import ClaudeCodeAdapter
from mcp_security_proxy.clients.claude_desktop import ClaudeDesktopAdapter
from mcp_security_proxy.clients.codex import CodexAdapter
from mcp_security_proxy.clients.gemini import GeminiAdapter
from mcp_security_proxy.clients.model import ClientId, Scope

NATIVE = loc.current_os_family()
WINDOWS = loc.OsFamily.WINDOWS


def _pairs(locations: list) -> list[tuple[Scope, Path]]:  # type: ignore[type-arg]
    return [(location.scope, location.path) for location in locations]


def test_current_os_family_matches_platform() -> None:
    expected = {"win32": WINDOWS, "darwin": loc.OsFamily.MACOS}.get(
        sys.platform, loc.OsFamily.LINUX
    )
    assert NATIVE is expected


def test_env_path_ignores_relative_and_empty_values(tmp_path: Path) -> None:
    env = {"A": "relative/dir", "B": "", "C": str(tmp_path)}
    assert loc.env_path(env, "A", NATIVE) is None
    assert loc.env_path(env, "B", NATIVE) is None
    assert loc.env_path(env, "C", NATIVE) == tmp_path
    assert loc.env_path(env, "MISSING", NATIVE) is None


def test_env_names_are_case_insensitive_on_windows_only(tmp_path: Path) -> None:
    env = {"programfiles": str(tmp_path)}
    assert loc.env_path(env, "ProgramFiles", WINDOWS) == tmp_path
    assert loc.env_path(env, "ProgramFiles", loc.OsFamily.LINUX) is None


def test_home_is_userprofile_on_windows_and_home_elsewhere(tmp_path: Path) -> None:
    env = {"USERPROFILE": str(tmp_path / "w"), "HOME": str(tmp_path / "p")}
    assert loc.home_dir(env, WINDOWS) == tmp_path / "w"
    assert loc.home_dir(env, loc.OsFamily.LINUX) == tmp_path / "p"
    assert loc.home_dir(env, loc.OsFamily.MACOS) == tmp_path / "p"


@pytest.mark.parametrize(
    "adapter", [ClaudeCodeAdapter(), ClaudeDesktopAdapter(), CodexAdapter(), GeminiAdapter()]
)
def test_relative_project_is_rejected(adapter: object) -> None:
    with pytest.raises(ValueError, match="absolute"):
        adapter.locations({}, Path("relative"))  # type: ignore[attr-defined]


@pytest.mark.parametrize(
    "adapter", [ClaudeCodeAdapter(), ClaudeDesktopAdapter(), CodexAdapter(), GeminiAdapter()]
)
def test_empty_env_never_falls_back_to_the_process_environment(
    adapter: object, tmp_path: Path
) -> None:
    # The process environment (isolated by tests/conftest.py) has homes for every client; an
    # empty mapping must yield no home-based location at all.
    found = adapter.locations({}, tmp_path)  # type: ignore[attr-defined]
    roots = {os.environ[name] for name in ("HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA")}
    for location in found:
        assert not any(str(location.path).startswith(root) for root in roots)
        assert location.scope in {Scope.PROJECT, Scope.MANAGED, Scope.SYSTEM}


# --- Claude Code -------------------------------------------------------------------------------


def test_claude_code_locations_project_first(tmp_path: Path) -> None:
    fx = claude_code_fixture(tmp_path)
    found = ClaudeCodeAdapter().locations(fx.env, fx.project)
    writable = [x for x in found if x.writable]
    assert _pairs(writable) == [
        (Scope.PROJECT, fx.project_file),
        (Scope.LOCAL, fx.user_file),
        (Scope.USER, fx.user_file),
    ]
    assert all(x.client is ClientId.CLAUDE_CODE for x in found)
    assert writable[0].project_root == fx.project
    assert writable[1].project_root == fx.project
    assert all(x.scope is Scope.MANAGED for x in found if not x.writable)


def test_claude_code_without_project_has_user_scope_only(tmp_path: Path) -> None:
    fx = claude_code_fixture(tmp_path)
    found = [x for x in ClaudeCodeAdapter().locations(fx.env, None) if x.writable]
    assert _pairs(found) == [(Scope.USER, fx.user_file)]


def test_claude_config_dir_moves_claude_json(tmp_path: Path) -> None:
    fx = claude_code_fixture(tmp_path, config_dir=True)
    found = ClaudeCodeAdapter().locations(fx.env, fx.project)
    assert fx.user_file == tmp_path / "claude-config" / ".claude.json"
    assert {x.path for x in found if x.scope in {Scope.USER, Scope.LOCAL}} == {fx.user_file}


def test_claude_code_managed_files_on_windows_come_from_env(tmp_path: Path) -> None:
    env = {"ProgramFiles": str(tmp_path / "pf"), "PROGRAMDATA": str(tmp_path / "pd")}
    found = ClaudeCodeAdapter(WINDOWS).locations(env, None)
    assert _pairs(found) == [
        (Scope.MANAGED, tmp_path / "pf" / "ClaudeCode" / "managed-mcp.json"),
        (Scope.MANAGED, tmp_path / "pd" / "ClaudeCode" / "managed-mcp.json"),
    ]
    assert not any(x.writable for x in found)


@pytest.mark.skipif(NATIVE is WINDOWS, reason="POSIX constants")
def test_claude_code_managed_file_posix_constant() -> None:
    paths = loc.claude_code_managed_files({}, NATIVE)
    assert [p.name for p in paths] == ["managed-mcp.json"]
    assert paths[0].parent.name in {"claude-code", "ClaudeCode"}


@pytest.mark.skipif(NATIVE is not WINDOWS, reason="Windows default")
def test_claude_code_managed_file_windows_program_data_default() -> None:
    assert loc.claude_code_managed_files({}, WINDOWS) == [
        Path("C:\\ProgramData\\ClaudeCode\\managed-mcp.json")
    ]


# --- Claude Desktop ----------------------------------------------------------------------------


def test_claude_desktop_windows_enumerates_msix_packages_and_appdata(tmp_path: Path) -> None:
    env = isolated_environment(tmp_path / "home")
    data = Path(env["LOCALAPPDATA"]) / "Claude-Data"
    for name in ("claude_b2", "claude_a1", "other"):
        (data / name).mkdir(parents=True)
    (data / "claude_file").write_bytes(b"")  # a file, not a package folder
    found = ClaudeDesktopAdapter(WINDOWS).locations(env, tmp_path)
    assert _pairs(found) == [
        (Scope.USER, data / "claude_a1" / "claude_desktop_config.json"),
        (Scope.USER, data / "claude_b2" / "claude_desktop_config.json"),
        (Scope.USER, Path(env["APPDATA"]) / "Claude" / "claude_desktop_config.json"),
    ]
    assert all(x.writable and x.client is ClientId.CLAUDE_DESKTOP for x in found)


def test_claude_desktop_macos_and_linux(tmp_path: Path) -> None:
    env = isolated_environment(tmp_path / "home")
    mac = ClaudeDesktopAdapter(loc.OsFamily.MACOS).locations(env, None)
    assert _pairs(mac) == [
        (
            Scope.USER,
            tmp_path
            / "home"
            / "Library"
            / "Application Support"
            / "Claude"
            / "claude_desktop_config.json",
        )
    ]
    assert ClaudeDesktopAdapter(loc.OsFamily.LINUX).locations(env, None) == []


# --- Codex -------------------------------------------------------------------------------------

_SERVER = {"s": stdio_server("npx", ["-y", "pkg"])}


def test_codex_trusted_project_is_located(tmp_path: Path) -> None:
    fx = codex_fixture(tmp_path, user_servers=_SERVER, project_servers=_SERVER)
    found = CodexAdapter().locations(fx.env, fx.project)
    assert _pairs(found) == [(Scope.PROJECT, fx.project_file), (Scope.USER, fx.user_file)]
    assert found[0].project_root == fx.project


def test_codex_untrusted_project_is_not_located(tmp_path: Path) -> None:
    fx = codex_fixture(tmp_path, project_servers=_SERVER, trust_project=False)
    assert _pairs(CodexAdapter().locations(fx.env, fx.project)) == [(Scope.USER, fx.user_file)]


def test_codex_trust_needs_trusted_level(tmp_path: Path) -> None:
    fx = codex_fixture(tmp_path, trust_project=False)
    key = str(fx.project).replace("'", "")
    fx.user_file.write_text(f"[projects.'{key}']\ntrust_level = \"untrusted\"\n", "utf-8")
    assert [x.scope for x in CodexAdapter().locations(fx.env, fx.project)] == [Scope.USER]


@pytest.mark.parametrize("content", [b"not = [valid", b"\xff\xfe", b""])
def test_codex_unreadable_trust_means_untrusted(tmp_path: Path, content: bytes) -> None:
    fx = codex_fixture(tmp_path)
    fx.user_file.write_bytes(content)
    assert [x.scope for x in CodexAdapter().locations(fx.env, fx.project)] == [Scope.USER]


def test_codex_missing_user_file_means_untrusted(tmp_path: Path) -> None:
    fx = codex_fixture(tmp_path)
    fx.user_file.unlink()
    assert _pairs(CodexAdapter().locations(fx.env, fx.project)) == [(Scope.USER, fx.user_file)]


def test_codex_home_defaults_to_dot_codex(tmp_path: Path) -> None:
    env = isolated_environment(tmp_path / "home")
    assert loc.codex_user_file(env, NATIVE) == tmp_path / "home" / ".codex" / "config.toml"


@pytest.mark.skipif(NATIVE is not WINDOWS, reason="Windows paths compare without case")
def test_codex_trust_key_case_insensitive_on_windows(tmp_path: Path) -> None:
    fx = codex_fixture(tmp_path, trust_project=False)
    fx.user_file.write_text(
        f"[projects.'{str(fx.project).upper()}']\ntrust_level = \"trusted\"\n", "utf-8"
    )
    assert [x.scope for x in CodexAdapter().locations(fx.env, fx.project)] == [
        Scope.PROJECT,
        Scope.USER,
    ]


# --- Gemini CLI --------------------------------------------------------------------------------


def test_gemini_locations_from_env(tmp_path: Path) -> None:
    fx = gemini_fixture(tmp_path)
    found = GeminiAdapter().locations(fx.env, fx.project)
    assert _pairs(found) == [
        (Scope.PROJECT, fx.project_file),
        (Scope.USER, fx.user_file),
        (Scope.SYSTEM, fx.system_file),
        (Scope.SYSTEM, fx.system_file.parent / "system-defaults.json"),
    ]
    assert [x.writable for x in found] == [True, True, False, False]


def test_gemini_defaults_follow_the_system_settings_directory(tmp_path: Path) -> None:
    env = {"GEMINI_CLI_SYSTEM_SETTINGS_PATH": str(tmp_path / "sys" / "s.json")}
    assert loc.gemini_system_defaults_file(env, NATIVE) == tmp_path / "sys" / "system-defaults.json"


def test_gemini_cli_home_moves_the_user_file(tmp_path: Path) -> None:
    env = isolated_environment(tmp_path / "home")
    env["GEMINI_CLI_HOME"] = str(tmp_path / "g")
    assert loc.gemini_user_file(env, NATIVE) == tmp_path / "g" / ".gemini" / "settings.json"


def test_gemini_project_at_home_is_the_user_file_only(tmp_path: Path) -> None:
    fx = gemini_fixture(tmp_path)
    found = GeminiAdapter().locations(fx.env, fx.home)
    assert [x.scope for x in found].count(Scope.PROJECT) == 0


def test_gemini_system_defaults_per_os() -> None:
    path = loc.gemini_system_settings_file({}, NATIVE)
    expected = {
        WINDOWS: "C:\\ProgramData\\gemini-cli\\settings.json",
        loc.OsFamily.MACOS: "/Library/Application Support/GeminiCli/settings.json",
        loc.OsFamily.LINUX: "/etc/gemini-cli/settings.json",
    }[NATIVE]
    assert path == Path(expected)
    other = loc.OsFamily.LINUX if NATIVE is WINDOWS else WINDOWS
    assert loc.gemini_system_settings_file({}, other) is None  # not absolute on this OS
