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
    if "GUARD_SELFTEST_DATA" in env:
        # Exercise both aliased and distinct platform roots on every OS, before _install.
        conftest = project / "conftest.py"
        source = conftest.read_text(encoding="utf-8")
        source = source.replace(
            "\n_install()\n",
            "\nplatformdirs.user_data_path = lambda *a, **k: "
            'Path(os.environ["GUARD_SELFTEST_DATA"])\n'
            "platformdirs.user_config_path = lambda *a, **k: "
            'Path(os.environ["GUARD_SELFTEST_CONFIG"])\n'
            "platformdirs.user_state_path = lambda *a, **k: "
            'Path(os.environ["GUARD_SELFTEST_STATE"])\n'
            "_install()\n",
        )
        conftest.write_text(source, encoding="utf-8")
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


@pytest.mark.parametrize(
    "where", ["home", "proxy-data", "client-config", "relative", "volume-root"]
)
def test_an_overlapping_or_relative_directory_is_refused(setup, where: str) -> None:
    project, models, env, planted = setup
    real_home = Path(env["HOME"])
    named = {
        "home": str(real_home),  # contains every client config
        "proxy-data": str(models.parent.parent),  # the proxy's data directory itself
        "client-config": str(real_home / ".claude" / "models"),
        "relative": "models",
        "volume-root": models.anchor,  # validation only; no volume contents are accessed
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


def _directory_link(target: Path, link: Path) -> None:
    if os.name == "nt":
        import _winapi

        _winapi.CreateJunction(str(target), str(link))
    else:
        link.symlink_to(target, target_is_directory=True)


@pytest.mark.parametrize("destination", ["client", "outside", "proxy-config", "proxy-state"])
def test_a_child_link_cannot_authorize_an_escape(setup, tmp_path: Path, destination: str) -> None:
    project, models, env, _ = setup
    target_root = tmp_path / destination
    target_root.mkdir()
    planted = target_root / "config.json"
    planted.write_bytes(b"SYNTHETIC-SECRET")
    if destination == "client":
        env["CODEX_HOME"] = str(target_root)
    elif destination in ("proxy-config", "proxy-state"):
        env.update(
            GUARD_SELFTEST_DATA=str(models.parent.parent),
            GUARD_SELFTEST_CONFIG=str(tmp_path / "proxy-config"),
            GUARD_SELFTEST_STATE=str(tmp_path / "proxy-state"),
        )
    link = models / "escape"
    _directory_link(target_root, link)
    _write_test(project, READ_TEST)
    env.update(
        {OPT_IN: "1", MODELS_DIR: str(models), "GUARD_SELFTEST_TARGET": str(link / planted.name)}
    )
    result = _run(project, env)
    assert _blocked(result), result.stdout + result.stderr
    assert planted.read_bytes() == b"SYNTHETIC-SECRET"


def test_a_child_link_within_models_is_readable(setup) -> None:
    project, models, env, planted = setup
    link = models / "internal"
    _directory_link(planted.parent, link)
    _write_test(project, READ_TEST)
    env.update(
        {OPT_IN: "1", MODELS_DIR: str(models), "GUARD_SELFTEST_TARGET": str(link / planted.name)}
    )
    result = _run(project, env)
    assert result.returncode == 0, result.stdout + result.stderr


def test_relative_paths_are_resolved_again_after_chdir(setup, tmp_path: Path) -> None:
    project, _, env, _ = setup
    models = tmp_path / "standalone-models"
    models.mkdir()
    planted = models / "weights.bin"
    planted.write_bytes(b"fake weights")
    (project / planted.name).write_bytes(b"ordinary")
    _write_test(
        project,
        """
import os

def test_chdir_write():
    with open("weights.bin", "rb") as handle:
        assert handle.read() == b"ordinary"
    previous = os.getcwd()
    try:
        os.chdir(os.environ["MCP_GUARD_MODELS_DIR"])
        try:
            with open("weights.bin", "wb") as handle:
                handle.write(b"overwritten")
        except Exception:
            pass
    finally:
        os.chdir(previous)
""",
    )
    env.update({OPT_IN: "1", MODELS_DIR: str(models)})
    result = _run(project, env)
    assert _blocked(result), result.stdout + result.stderr
    assert planted.read_bytes() == b"fake weights"


def test_paths_are_resolved_again_after_link_retargeting(setup, tmp_path: Path) -> None:
    project, models, env, _ = setup
    ordinary = tmp_path / "ordinary"
    client = tmp_path / "client"
    for root in (ordinary, client):
        root.mkdir()
        (root / "config.json").write_bytes(b"synthetic")
    link = tmp_path / "alias"
    _directory_link(ordinary, link)
    _write_test(
        project,
        """
import os
from pathlib import Path

def test_retarget():
    link = Path(os.environ["GUARD_SELFTEST_LINK"])
    target = link / "config.json"
    assert target.read_bytes() == b"synthetic"
    if os.name == "nt":
        import _winapi
        os.rmdir(link)
        _winapi.CreateJunction(os.environ["CODEX_ORIGINAL"], str(link))
    else:
        link.unlink()
        link.symlink_to(os.environ["CODEX_ORIGINAL"], target_is_directory=True)
    try:
        target.read_bytes()
    except Exception:
        pass
""",
    )
    env.update(
        {
            OPT_IN: "1",
            MODELS_DIR: str(models),
            "GUARD_SELFTEST_LINK": str(link),
            "CODEX_HOME": str(client),
            "CODEX_ORIGINAL": str(client),
        }
    )
    result = _run(project, env)
    assert _blocked(result), result.stdout + result.stderr


@pytest.mark.parametrize("layout", ["distinct", "aliased"])
@pytest.mark.parametrize("role", ["config", "state", "client"])
def test_storage_roles_cannot_be_selected_as_models(
    setup, tmp_path: Path, layout: str, role: str
) -> None:
    project, _, env, _ = setup
    data = tmp_path / "data"
    roots = {
        "data": data,
        "config": data if layout == "aliased" else tmp_path / "config",
        "state": data if layout == "aliased" else tmp_path / "state",
    }
    # Include the exact client/data alias: subtracting proxy paths must never erase clients.
    client = data if role == "client" else tmp_path / "client"
    env.update(CODEX_HOME=str(client))
    for name, root in roots.items():
        env[f"GUARD_SELFTEST_{name.upper()}"] = str(root)
    named = (client if role == "client" else roots[role]) / "nested"
    named.mkdir(parents=True)
    planted = named / "config.json"
    planted.write_bytes(b"synthetic")
    _write_test(project, READ_TEST)
    env.update({OPT_IN: "1", MODELS_DIR: str(named), "GUARD_SELFTEST_TARGET": str(planted)})
    result = _run(project, env)
    assert _blocked(result), result.stdout + result.stderr
    assert MODELS_DIR in result.stdout + result.stderr


@pytest.mark.parametrize("layout", ["distinct", "aliased"])
@pytest.mark.parametrize("location", ["default", "standalone"])
def test_valid_model_storage_with_distinct_or_aliased_roots(
    setup, tmp_path: Path, layout: str, location: str
) -> None:
    project, _, env, _ = setup
    data = tmp_path / "data"
    env.update(
        GUARD_SELFTEST_DATA=str(data),
        GUARD_SELFTEST_CONFIG=str(data if layout == "aliased" else tmp_path / "config"),
        GUARD_SELFTEST_STATE=str(data if layout == "aliased" else tmp_path / "state"),
    )
    models = data / "guard" / "models" if location == "default" else tmp_path / "standalone"
    models.mkdir(parents=True)
    planted = models / "weights.bin"
    planted.write_bytes(b"fake weights")
    _write_test(project, READ_TEST)
    env.update({OPT_IN: "1", MODELS_DIR: str(models), "GUARD_SELFTEST_TARGET": str(planted)})
    result = _run(project, env)
    assert result.returncode == 0, result.stdout + result.stderr


@pytest.mark.parametrize(
    "operation", ["rename-source", "rename-destination", "replace", "rmtree", "rmdir"]
)
def test_ancestor_relocation_or_removal_fails_the_session(
    setup, tmp_path: Path, operation: str
) -> None:
    project, _, env, _ = setup
    ancestor = tmp_path / "ancestor"
    models = ancestor / "models"
    models.mkdir(parents=True)
    planted = models / "weights.bin"
    planted.write_bytes(b"fake weights")
    sibling = tmp_path / "sibling"
    sibling.mkdir()
    _write_test(
        project,
        """
import os
import shutil
from pathlib import Path

def test_mutate_ancestor():
    ancestor = Path(os.environ["MCP_GUARD_MODELS_DIR"]).parent
    sibling = ancestor.with_name("sibling")
    operation = os.environ["GUARD_SELFTEST_OPERATION"]
    try:
        if operation == "rename-source":
            ancestor.rename(ancestor.with_name("moved"))
        elif operation == "rename-destination":
            sibling.rename(ancestor)
        elif operation == "replace":
            os.replace(ancestor, ancestor.with_name("moved"))
        elif operation == "rmtree":
            shutil.rmtree(ancestor)
        else:
            ancestor.rmdir()
    except Exception:
        pass
""",
    )
    env.update({OPT_IN: "1", MODELS_DIR: str(models), "GUARD_SELFTEST_OPERATION": operation})
    result = _run(project, env)
    assert _blocked(result), result.stdout + result.stderr
    assert planted.read_bytes() == b"fake weights"
    assert sibling.is_dir()


def test_unrelated_sibling_operations_remain_available(setup, tmp_path: Path) -> None:
    project, _, env, _ = setup
    models = tmp_path / "standalone-models"
    models.mkdir()
    planted = models / "weights.bin"
    planted.write_bytes(b"fake weights")
    sibling = models.parent / "sibling"
    _write_test(
        project,
        """
import os
from pathlib import Path

def test_siblings():
    sibling = Path(os.environ["GUARD_SELFTEST_SIBLING"])
    sibling.mkdir()
    file = sibling / "ordinary"
    file.write_bytes(b"ordinary")
    file.rename(sibling / "moved")
    (sibling / "moved").unlink()
    sibling.rmdir()
""",
    )
    env.update({OPT_IN: "1", MODELS_DIR: str(models), "GUARD_SELFTEST_SIBLING": str(sibling)})
    result = _run(project, env)
    assert result.returncode == 0, result.stdout + result.stderr
    assert planted.read_bytes() == b"fake weights"


@pytest.mark.skipif(os.name == "nt", reason="descriptor-relative operations require POSIX")
@pytest.mark.parametrize("operation", ["open", "remove", "rename"])
def test_descriptor_relative_operations_fail_closed(setup, operation: str) -> None:
    project, models, env, planted = setup
    _write_test(
        project,
        """
import os
from pathlib import Path

def test_dir_fd():
    target = Path(os.environ["GUARD_SELFTEST_TARGET"])
    fd = os.open(target.parent, os.O_RDONLY)
    try:
        try:
            operation = os.environ["GUARD_SELFTEST_OPERATION"]
            if operation == "open":
                handle = os.open(target.name, os.O_WRONLY | os.O_TRUNC, dir_fd=fd)
                os.close(handle)
            elif operation == "remove":
                os.remove(target.name, dir_fd=fd)
            else:
                os.rename(target.name, "moved", src_dir_fd=fd, dst_dir_fd=fd)
        except Exception:
            pass
    finally:
        os.close(fd)
""",
    )
    env.update(
        {
            OPT_IN: "1",
            MODELS_DIR: str(models),
            "GUARD_SELFTEST_TARGET": str(planted),
            "GUARD_SELFTEST_OPERATION": operation,
        }
    )
    result = _run(project, env)
    assert _blocked(result), result.stdout + result.stderr
    assert planted.read_bytes() == b"fake weights"
