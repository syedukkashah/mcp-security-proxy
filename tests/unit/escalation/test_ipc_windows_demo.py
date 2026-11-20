"""Exercise the owner handoff helpers without a second account or real data."""

from __future__ import annotations

import json
import os
import secrets
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from mcp_security_proxy.escalation.ipc_windows import PIPE_PREFIX, WindowsAccess, WindowsPipe

pytestmark = [pytest.mark.integration, pytest.mark.skipif(os.name != "nt", reason="Windows proof")]
FIXTURES = Path(__file__).resolve().parents[2] / "fixtures"


def test_bounded_fixture_cleanup() -> None:
    result = subprocess.run(  # noqa: S603 -- trusted interpreter and test fixture, no shell
        [sys.executable, str(FIXTURES / "terminal_ipc_demo.py"), "--serve", "--seconds", "1"],
        capture_output=True,
        text=True,
        timeout=10,
        check=True,
    )
    lines = result.stdout.splitlines()
    state = json.loads(lines[0])
    assert state["lifetime_s"] == 1
    assert not Path(state["directory"]).exists()
    assert not Path(state["file"]).exists()
    assert "Fixture closed and temporary files removed." in lines


def test_powershell_probe_same_user_control(tmp_path: Path) -> None:
    powershell = shutil.which("powershell.exe")
    if powershell is None:
        pytest.skip("PowerShell unavailable for the manual-proof helper control")
    access = WindowsAccess()
    endpoint = PIPE_PREFIX + secrets.token_hex(16)
    directory = tmp_path / "private"
    with access.private_directory(directory, create=True):
        path = directory / "fixture.json"
        access.write_private(path, b'{"test_only":true}')
        with WindowsPipe.create(access, endpoint):
            result = subprocess.run(  # noqa: S603 -- resolved PowerShell, trusted fixture/arguments
                [
                    powershell,
                    "-NoProfile",
                    "-NonInteractive",
                    "-File",
                    str(FIXTURES / "terminal_ipc_probe.ps1"),
                    "-Pipe",
                    endpoint,
                    "-File",
                    str(path),
                    "-Directory",
                    str(directory),
                    "-OwnerSid",
                    access.sid,
                    "-SameUserControl",
                ],
                capture_output=True,
                text=True,
                timeout=15,
                check=True,
            )
    assert "ALLOW pipe: same-user control" in result.stdout
    assert "ALLOW file: same-user control" in result.stdout
    assert "ALLOW directory: same-user control" in result.stdout
    assert "expected results: 3/3" in result.stdout
