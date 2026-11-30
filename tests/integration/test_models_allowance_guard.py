"""Self-test of the read-only models allowance in ``tests/conftest.py`` (ADR-0009, ADR-0016).

Each case runs a generated test in a pytest subprocess whose home variables point at a
throwaway "real" home, never this machine's, so the "real default model directory" is a
directory under that throwaway home. Nothing here touches a real model directory.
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
GUARD_NAME = "real-client-config-guard"
OPT_IN = "MCP_GUARD_TRANSPORT_MODELS"
MODELS_DIR = "MCP_GUARD_MODELS_DIR"

READ_TEST = """
import os


def test_read():
    with open(os.environ["GUARD_SELFTEST_TARGET"], "rb") as handle:
        handle.read()
"""

WRITE_TEST = """
import os


def test_write_and_swallow():
    try:
        with open(os.environ["GUARD_SELFTEST_TARGET"], "ab") as handle:
            handle.write(b"x")
    except Exception:
        pass
"""

MUTATE_TEST = """
import os
from pathlib import Path


def test_mutate_and_swallow():
    target = Path(os.environ["GUARD_SELFTEST_TARGET"])
    for change in (
        lambda: (target.parent / "new-dir").mkdir(),
        lambda: os.replace(target, target.with_name("moved")),
        lambda: target.unlink(),
        lambda: os.chmod(target, 0o600),
    ):
        try:
            change()
        except Exception:
            pass
"""


def _env(real_home: Path, isolated: tuple[str, ...]) -> dict[str, str]:
    """A subprocess environment whose homes are the throwaway ``real_home``; no opt-in."""
    env = {
        k: v for k, v in os.environ.items() if k not in isolated and k not in (OPT_IN, MODELS_DIR)
    }
    env.update(
        HOME=str(real_home),
        USERPROFILE=str(real_home),
        APPDATA=str(real_home / "AppData" / "Roaming"),
        LOCALAPPDATA=str(real_home / "AppData" / "Local"),
        WIN_PD_OVERRIDE_APPDATA=str(real_home / "AppData" / "Roaming"),
        WIN_PD_OVERRIDE_LOCAL_APPDATA=str(real_home / "AppData" / "Local"),
        WIN_PD_OVERRIDE_COMMON_APPDATA=str(real_home / "ProgramData"),
        PYTHONDONTWRITEBYTECODE="1",
    )
    return env


def _default_models_dir(env: dict[str, str]) -> Path:
    """The default model directory as a process with ``env`` names it (no file is opened)."""
    code = (
        "from mcp_security_proxy.guard.artifacts import default_models_dir; "
        "print(default_models_dir())"
    )
    # Fixed arguments: this interpreter prints one computed path.
    done = subprocess.run(  # noqa: S603
        [sys.executable, "-c", code],
        env=env,
        capture_output=True,
        text=True,
        check=True,
        timeout=60,
    )
    return Path(done.stdout.strip())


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


@pytest.fixture
def setup(
    tmp_path: Path, isolated_variables: tuple[str, ...]
) -> tuple[Path, Path, dict[str, str], Path]:
    """(project, throwaway default model directory, subprocess env, a planted model file)."""
    real_home = tmp_path / "real-home"
    real_home.mkdir()
    project = tmp_path / "project"
    project.mkdir()
    (project / "pytest.ini").write_text("[pytest]\n", encoding="utf-8")
    env = _env(real_home, isolated_variables)
    models = _default_models_dir(env)
    assert models.is_relative_to(real_home), models
    planted = models / "profile" / "rev" / "model.safetensors"
    planted.parent.mkdir(parents=True)
    planted.write_bytes(b"fake weights")
    return project, models, env, planted


def _write_test(project: Path, source: str) -> None:
    (project / "test_generated.py").write_text(source, encoding="utf-8")


def _blocked(result: subprocess.CompletedProcess[str]) -> bool:
    return result.returncode != 0 and GUARD_NAME in result.stdout + result.stderr


def test_the_default_model_directory_is_refused_without_the_opt_in(setup) -> None:
    project, models, env, planted = setup
    _write_test(project, READ_TEST)
    env[MODELS_DIR] = str(models)  # named, but the opt-in is missing
    env["GUARD_SELFTEST_TARGET"] = str(planted)
    assert _blocked(_run(project, env))


def test_the_opt_in_allows_reading_the_named_directory(setup) -> None:
    project, models, env, planted = setup
    _write_test(project, READ_TEST)
    env.update({OPT_IN: "1", MODELS_DIR: str(models), "GUARD_SELFTEST_TARGET": str(planted)})
    result = _run(project, env)
    assert result.returncode == 0, result.stdout[-2000:]


@pytest.mark.parametrize("source", [WRITE_TEST, MUTATE_TEST], ids=["write-open", "fs-change"])
def test_the_opt_in_refuses_writes_in_the_named_directory(setup, source: str) -> None:
    project, models, env, planted = setup
    _write_test(project, source)
    env.update({OPT_IN: "1", MODELS_DIR: str(models), "GUARD_SELFTEST_TARGET": str(planted)})
    result = _run(project, env)
    assert _blocked(result), result.stdout[-2000:]
    assert planted.read_bytes() == b"fake weights"
    assert not (planted.parent / "new-dir").exists()


def test_another_named_directory_leaves_the_default_one_refused(setup, tmp_path: Path) -> None:
    project, _, env, planted = setup
    copy = tmp_path / "models-copy"
    copy.mkdir()
    _write_test(project, READ_TEST)
    env.update({OPT_IN: "1", MODELS_DIR: str(copy), "GUARD_SELFTEST_TARGET": str(planted)})
    assert _blocked(_run(project, env))


def test_writes_are_refused_in_a_named_directory_outside_the_protected_ones(
    setup, tmp_path: Path
) -> None:
    project, _, env, _ = setup
    copy = tmp_path / "models-copy"
    copy.mkdir()
    target = copy / "model.safetensors"
    target.write_bytes(b"fake weights")
    _write_test(project, WRITE_TEST)
    env.update({OPT_IN: "1", MODELS_DIR: str(copy), "GUARD_SELFTEST_TARGET": str(target)})
    assert _blocked(_run(project, env))
    assert target.read_bytes() == b"fake weights"


@pytest.mark.parametrize("where", ["home", "proxy-data", "client-config", "relative"])
def test_an_overlapping_or_relative_directory_is_refused(setup, where: str) -> None:
    project, models, env, planted = setup
    real_home = Path(env["HOME"])
    named = {
        "home": str(real_home),  # contains every client config
        "proxy-data": str(models.parent.parent),  # the proxy's data directory itself
        "client-config": str(real_home / ".claude" / "models"),
        "relative": "models",
    }[where]
    _write_test(project, READ_TEST)
    env.update({OPT_IN: "1", MODELS_DIR: named, "GUARD_SELFTEST_TARGET": str(planted)})
    result = _run(project, env)
    assert result.returncode != 0
    assert GUARD_NAME in result.stdout + result.stderr
    assert MODELS_DIR in result.stdout + result.stderr


def test_this_session_has_no_models_allowance(models_allowance: tuple[str, ...]) -> None:
    # CI and ordinary runs never set the opt-in.
    if os.environ.get(OPT_IN) != "1":
        assert models_allowance == ()
