"""The session-wide isolation of ``tests/conftest.py`` is in effect (ADR-0016)."""

from __future__ import annotations

import os
from collections.abc import Callable, Mapping
from pathlib import Path

import platformdirs
import pytest

# Fixed system and managed locations are per OS family: a path of the other family would only
# become a relative path under this OS's ``abspath``.
if os.name == "nt":
    FIXED_SYSTEM_PATHS = [
        Path(r"C:\ProgramData\gemini-cli"),
        Path(r"C:\ProgramData\ClaudeCode"),
        Path(r"C:\Program Files\ClaudeCode"),
    ]
    OTHER_OS_PATHS = [Path("/etc/codex"), Path("/etc/claude-code")]
else:
    FIXED_SYSTEM_PATHS = [
        Path("/etc/gemini-cli"),
        Path("/etc/claude-code"),
        Path("/etc/codex"),
        Path("/Library/Application Support/ClaudeCode"),
    ]
    OTHER_OS_PATHS = [Path(r"C:\ProgramData\ClaudeCode")]


def _norm(path: Path) -> str:
    return os.path.normcase(os.path.abspath(path))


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
        *FIXED_SYSTEM_PATHS,
    ]
    for path in expected:
        assert _norm(path) in paths, path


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
        *FIXED_SYSTEM_PATHS,
        program_data / "ClaudeCode",
        program_data / "gemini-cli",
    ]
    for path in expected:
        assert _norm(path) in paths, path
    for other in OTHER_OS_PATHS:
        assert _norm(other) not in paths, other


@pytest.mark.skipif(os.name != "nt", reason="the MSIX build of Claude Desktop is Windows only")
def test_claude_data_under_local_app_data_is_protected_as_a_whole(
    tmp_path: Path, protected_paths_for: Callable[[Mapping[str, str]], tuple[str, ...]]
) -> None:
    local = tmp_path / "local"  # absent on disk: the guard must not need to list it
    paths = protected_paths_for({"LOCALAPPDATA": str(local)})
    assert _norm(local / "Claude-Data") in paths
    assert not any(path.startswith(_norm(local / "Claude-Data") + os.sep) for path in paths)


@pytest.mark.skipif(os.name != "nt", reason="Program Files is Windows only")
def test_claude_code_under_program_files_is_protected(
    tmp_path: Path, protected_paths_for: Callable[[Mapping[str, str]], tuple[str, ...]]
) -> None:
    paths = protected_paths_for({"ProgramFiles": str(tmp_path / "pf")})
    assert _norm(tmp_path / "pf" / "ClaudeCode") in paths


@pytest.mark.skipif(os.name == "nt", reason="Windows protects Claude-Data")
def test_claude_data_is_not_protected_on_posix(
    tmp_path: Path, protected_paths_for: Callable[[Mapping[str, str]], tuple[str, ...]]
) -> None:
    paths = protected_paths_for({"LOCALAPPDATA": str(tmp_path / "local")})
    assert _norm(tmp_path / "local" / "Claude-Data") not in paths


def test_environment_values_that_are_not_absolute_here_are_skipped(
    protected_paths_for: Callable[[Mapping[str, str]], tuple[str, ...]],
) -> None:
    relative = {
        "PROGRAMDATA": "pd-rel",
        "LOCALAPPDATA": "la-rel",
        "APPDATA": "ad-rel",
        "CODEX_HOME": "cx-rel",
        "GEMINI_CLI_HOME": "gh-rel",
    }
    paths = protected_paths_for(relative)
    for marker in relative.values():
        assert not any(marker in path for path in paths), marker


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


@pytest.mark.parametrize(
    "where",
    [
        platformdirs.user_data_path,
        platformdirs.user_config_path,
        platformdirs.user_state_path,
        platformdirs.user_cache_path,
    ],
    ids=["data", "config", "state", "cache"],
)
def test_the_proxy_directories_resolve_inside_the_temporary_root(
    isolated_root: Path, where: Callable[..., Path]
) -> None:
    assert where("mcp-security-proxy", appauthor=False).resolve().is_relative_to(isolated_root)
    assert where("mcp-security-proxy").resolve().is_relative_to(isolated_root)


@pytest.mark.skipif(os.name != "nt", reason="WIN_PD_OVERRIDE_* is read on Windows only")
@pytest.mark.parametrize(
    ("variable", "roaming"),
    [("WIN_PD_OVERRIDE_LOCAL_APPDATA", False), ("WIN_PD_OVERRIDE_APPDATA", True)],
)
def test_platformdirs_follows_the_override_the_guard_sets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, variable: str, roaming: bool
) -> None:
    # platformdirs ignores APPDATA and LOCALAPPDATA here and asks the known-folder API, which
    # a folder redirection points at the real profile; the override is what the guard relies on.
    monkeypatch.setenv(variable, str(tmp_path))
    path = platformdirs.user_data_path("mcp-security-proxy", appauthor=False, roaming=roaming)
    assert path == tmp_path / "mcp-security-proxy"


def test_the_real_proxy_directories_are_blocked(
    isolated_root: Path,
    protected_client_paths: tuple[str, ...],
    protected_proxy_paths: tuple[str, ...],
) -> None:
    # Computed before isolation; tests/integration/test_client_config_guard.py opens one.
    assert protected_proxy_paths
    root = os.path.normcase(str(isolated_root))
    for path in protected_proxy_paths:
        assert path in protected_client_paths
        assert not path.startswith(root), path
