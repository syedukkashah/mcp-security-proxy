"""Self-test of the real-client-config guard in ``tests/conftest.py`` (ADR-0016).

A generated test opens a planted config in a pytest subprocess whose home variables point at a
throwaway "real" home, never this machine's. The subprocess run must fail and name the guard.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

pytestmark = pytest.mark.integration

CONFTEST = Path(__file__).resolve().parents[1] / "conftest.py"
PLANTED_MARKER = "FAKE-PLANTED_MARKER-CONTENT-MUST-NEVER-BE-PRINTED"

DIRECT_TEST = """
import os


def test_open_planted_config():
    with open(os.environ["GUARD_SELFTEST_TARGET"], "rb") as handle:
        handle.read()
"""

SWALLOWED_TEST = """
import os


def test_open_planted_config_and_swallow():
    try:
        open(os.environ["GUARD_SELFTEST_TARGET"], "rb").read()
    except Exception:
        pass
"""

CONTROL_TEST = """
import os


def test_open_ordinary_file():
    with open(os.environ["GUARD_SELFTEST_CONTROL"], "rb") as handle:
        handle.read()
"""

# (path under the throwaway home, variable that is pointed at that path's directory, or None)
TARGETS = [
    pytest.param(".claude.json", None, id="claude-user-file"),
    pytest.param(".claude/settings.json", None, id="claude-dir"),
    pytest.param(".codex/config.toml", None, id="codex-home-default"),
    pytest.param(".gemini/settings.json", None, id="gemini-user"),
    pytest.param("elsewhere/config.toml", "CODEX_HOME", id="codex-home-variable"),
    pytest.param("elsewhere/.claude.json", "CLAUDE_CONFIG_DIR", id="claude-config-dir"),
]


def _env(
    real_home: Path, extra: tuple[str, Path] | None, isolated: tuple[str, ...]
) -> dict[str, str]:
    """A pytest subprocess environment whose homes are the throwaway ``real_home``."""
    env = {k: v for k, v in os.environ.items() if k not in isolated}
    env.update(
        HOME=str(real_home),
        USERPROFILE=str(real_home),
        APPDATA=str(real_home / "AppData" / "Roaming"),
        LOCALAPPDATA=str(real_home / "AppData" / "Local"),
        # platformdirs on Windows takes these, not APPDATA or LOCALAPPDATA.
        WIN_PD_OVERRIDE_APPDATA=str(real_home / "AppData" / "Roaming"),
        WIN_PD_OVERRIDE_LOCAL_APPDATA=str(real_home / "AppData" / "Local"),
        WIN_PD_OVERRIDE_COMMON_APPDATA=str(real_home / "ProgramData"),
        PYTHONDONTWRITEBYTECODE="1",
    )
    if extra is not None:
        env[extra[0]] = str(extra[1])
    return env


def _run(project: Path, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    shutil.copy(CONFTEST, project / "conftest.py")
    # Fixed arguments run pytest from this interpreter; the project holds only generated files.
    return subprocess.run(  # noqa: S603
        [
            sys.executable,
            "-m",
            "pytest",
            "-p",
            "no:cacheprovider",
            "-c",
            str(project / "pytest.ini"),
            "--rootdir",
            str(project),
            "-q",
            str(project),
        ],
        cwd=project,
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=120,
    )


def _project(tmp_path: Path, test_source: str) -> tuple[Path, Path]:
    real_home = tmp_path / "real-home"
    real_home.mkdir()
    project = tmp_path / "project"
    project.mkdir()
    (project / "pytest.ini").write_text("[pytest]\n", encoding="utf-8")
    (project / "test_generated.py").write_text(test_source, encoding="utf-8")
    return real_home, project


def _plant(real_home: Path, relative: str) -> Path:
    target = real_home / relative
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(f'{{"secret": "{PLANTED_MARKER}"}}', encoding="utf-8")
    return target


@pytest.mark.parametrize(("relative", "variable"), TARGETS)
@pytest.mark.parametrize("source", [DIRECT_TEST, SWALLOWED_TEST], ids=["raised", "swallowed"])
def test_opening_a_real_config_fails_the_session(
    tmp_path: Path,
    isolated_variables: tuple[str, ...],
    relative: str,
    variable: str | None,
    source: str,
) -> None:
    real_home, project = _project(tmp_path, source)
    target = _plant(real_home, relative)
    extra = (variable, target.parent) if variable else None
    env = _env(real_home, extra, isolated_variables)
    env["GUARD_SELFTEST_TARGET"] = str(target)

    result = _run(project, env)

    output = result.stdout + result.stderr
    assert result.returncode != 0, output
    assert "real-client-config-guard" in output
    assert str(target) in output
    assert PLANTED_MARKER not in output


def _proxy_data_dir(env: dict[str, str], cwd: Path) -> Path:
    """The proxy's data directory that ``platformdirs`` names under ``env``, without the guard."""
    code = (
        "import platformdirs; "
        "print(platformdirs.user_data_path('mcp-security-proxy', appauthor=False))"
    )
    # Fixed arguments run this interpreter; no conftest is involved, so the path is the "real" one.
    result = subprocess.run(  # noqa: S603
        [sys.executable, "-c", code],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        check=True,
        timeout=60,
    )
    return Path(result.stdout.strip())


@pytest.mark.parametrize("source", [DIRECT_TEST, SWALLOWED_TEST], ids=["raised", "swallowed"])
def test_opening_the_real_proxy_data_directory_fails_the_session(
    tmp_path: Path, isolated_variables: tuple[str, ...], source: str
) -> None:
    real_home, project = _project(tmp_path, source)
    env = _env(real_home, None, isolated_variables)
    data = _proxy_data_dir(env, tmp_path)
    assert data.is_relative_to(real_home), data  # never this machine's directory
    target = _plant(real_home, str(data.relative_to(real_home) / "clients" / "records.json"))
    env["GUARD_SELFTEST_TARGET"] = str(target)

    result = _run(project, env)

    output = result.stdout + result.stderr
    assert result.returncode != 0, output
    assert "real-client-config-guard" in output
    assert str(target) in output
    assert PLANTED_MARKER not in output


def test_ordinary_files_are_not_blocked(
    tmp_path: Path, isolated_variables: tuple[str, ...]
) -> None:
    real_home, project = _project(tmp_path, CONTROL_TEST)
    _plant(real_home, ".claude.json")
    control = tmp_path / "ordinary.txt"
    control.write_text("not a client configuration", encoding="utf-8")
    env = _env(real_home, None, isolated_variables)
    env["GUARD_SELFTEST_CONTROL"] = str(control)

    result = _run(project, env)

    assert result.returncode == 0, result.stdout + result.stderr
    assert "real-client-config-guard" not in result.stdout + result.stderr
