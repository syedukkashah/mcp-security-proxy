"""The session-wide isolation of ``tests/conftest.py`` is in effect (ADR-0016)."""

from __future__ import annotations

import os
from collections.abc import Callable, Mapping
from pathlib import Path

import pytest


def test_every_variable_points_inside_the_temporary_root(
    isolated_root: Path, isolated_variables: tuple[str, ...]
) -> None:
    root = os.path.normcase(str(isolated_root))
    for name in isolated_variables:
        assert os.path.normcase(os.environ[name]).startswith(root), name


def test_home_is_isolated(isolated_root: Path) -> None:
    assert Path.home().resolve().is_relative_to(isolated_root)
    assert Path("~").expanduser().resolve().is_relative_to(isolated_root)


def test_temp_variables_are_left_alone(isolated_root: Path) -> None:
    assert os.environ["PATH"]
    for name in ("TEMP", "TMP", "TMPDIR"):
        value = os.environ.get(name)
        if value is not None:
            assert not Path(value).resolve().is_relative_to(isolated_root), name


def test_protected_paths_are_not_the_isolated_ones(
    isolated_root: Path, protected_client_paths: tuple[str, ...]
) -> None:
    assert protected_client_paths
    root = os.path.normcase(str(isolated_root))
    assert not any(path.startswith(root) for path in protected_client_paths)


def test_protected_paths_cover_the_documented_locations(
    tmp_path: Path, protected_paths_for: Callable[[Mapping[str, str]], tuple[str, ...]]
) -> None:
    home = tmp_path / "home"
    env = {
        "USERPROFILE" if os.name == "nt" else "HOME": str(home),
        "APPDATA": str(tmp_path / "appdata"),
        "CLAUDE_CONFIG_DIR": str(tmp_path / "cc"),
        "CODEX_HOME": str(tmp_path / "cx"),
        "GEMINI_CLI_HOME": str(tmp_path / "gh"),
        "GEMINI_CLI_SYSTEM_SETTINGS_PATH": str(tmp_path / "sys" / "settings.json"),
        "GEMINI_CLI_SYSTEM_DEFAULTS_PATH": str(tmp_path / "sys" / "defaults.json"),
    }
    paths = protected_paths_for(env)
    expected = [
        home / ".claude.json",
        home / ".claude",
        home / ".codex",
        home / ".gemini",
        home / "Library" / "Application Support" / "Claude",
        tmp_path / "cc",
        tmp_path / "cx",
        tmp_path / "gh" / ".gemini",
        tmp_path / "sys" / "settings.json",
        tmp_path / "sys" / "defaults.json",
        tmp_path / "appdata" / "Claude",
        Path("/etc/gemini-cli"),
    ]
    for path in expected:
        assert os.path.normcase(os.path.abspath(path)) in paths, path
    assert os.path.normcase("C:\\ProgramData\\gemini-cli") in paths


@pytest.mark.parametrize("name", [".claude.json", ".claude/x.json", ".codex/config.toml"])
def test_the_isolated_home_may_hold_files_with_client_names(name: str) -> None:
    # The isolated home mirrors the real layout; opening there is what the tests do.
    target = Path.home() / name
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("{}", encoding="utf-8")
    assert target.read_text(encoding="utf-8") == "{}"


def test_protected_paths_cover_system_and_managed_locations(
    tmp_path: Path, protected_paths_for: Callable[[Mapping[str, str]], tuple[str, ...]]
) -> None:
    program_data = tmp_path / "programdata"
    paths = protected_paths_for({"PROGRAMDATA": str(program_data)})
    expected = [
        Path("C:\\ProgramData\\ClaudeCode"),
        Path("/etc/claude-code"),
        Path("/Library/Application Support/ClaudeCode"),
        Path("/etc/codex"),
        program_data / "ClaudeCode",
        program_data / "gemini-cli",
    ]
    for path in expected:
        assert os.path.normcase(os.path.abspath(path)) in paths, path


def test_store_packages_of_claude_desktop_are_protected(
    tmp_path: Path, protected_paths_for: Callable[[Mapping[str, str]], tuple[str, ...]]
) -> None:
    packages = tmp_path / "local" / "Packages"
    for name in ("Claude_pzs8sxrjxfjjc", "claudeCLI_x", "Microsoft.Other_abc"):
        (packages / name).mkdir(parents=True)
    (packages / "Claude_pzs8sxrjxfjjc" / "marker").write_text("inside", encoding="utf-8")

    paths = protected_paths_for({"LOCALAPPDATA": str(tmp_path / "local")})

    def has(path: Path) -> bool:
        return os.path.normcase(os.path.abspath(path)) in paths

    assert has(packages / "Claude_pzs8sxrjxfjjc")
    assert has(packages / "claudeCLI_x")
    assert not has(packages / "Microsoft.Other_abc")
    assert not has(packages)


def test_missing_packages_directory_is_not_an_error(
    tmp_path: Path, protected_paths_for: Callable[[Mapping[str, str]], tuple[str, ...]]
) -> None:
    assert protected_paths_for({"LOCALAPPDATA": str(tmp_path / "absent")})
