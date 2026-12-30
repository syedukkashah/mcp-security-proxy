"""Smoke tests exercising the installed package in subprocesses."""

import shutil
import subprocess
import sys

import pytest

from mcp_security_proxy import __version__

pytestmark = pytest.mark.integration


def _assert_prints_version(argv: list[str]) -> None:
    # Fixed arguments invoke our own installed CLI, with no shell or external service.
    result = subprocess.run(argv, capture_output=True, text=True, check=False, timeout=30)  # noqa: S603
    assert result.returncode == 0
    assert result.stdout == f"mcp-security-proxy {__version__}\n"
    assert result.stderr == ""


def test_module_entrypoint() -> None:
    _assert_prints_version([sys.executable, "-m", "mcp_security_proxy", "--version"])


def test_console_script() -> None:
    executable = shutil.which("mcp-security-proxy")
    assert executable is not None, (
        "installed mcp-security-proxy console script was not found on PATH; run uv sync --locked"
    )
    # Resolve only the project entry point.
    _assert_prints_version([executable, "--version"])
