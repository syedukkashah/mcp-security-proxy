"""Public terminal commands must stay independent of SDK/guard initialization."""

import os
import subprocess
import sys
from pathlib import Path

import pytest


@pytest.mark.integration
@pytest.mark.parametrize("entry", ["module", "console"])
@pytest.mark.parametrize(
    ("args", "expected"),
    [
        (["approve", "--help"], 0),
        (["mode", "--help"], 0),
        (["mode", "--list"], 0),
        (["approve"], 2),
        (["approve", "--yes"], 2),
        (["mode", "--all"], 2),
    ],
)
def test_public_terminal_entry_is_lightweight_and_isolated(tmp_path, entry, args, expected):
    # Exercise the actual module path or installed console script with an import tripwire.
    # sitecustomize is a test-only module in this subprocess's private directory.
    (tmp_path / "sitecustomize.py").write_text(
        "import sys, importlib.abc\n"
        "class Reject(importlib.abc.MetaPathFinder):\n"
        " def find_spec(self, fullname, path=None, target=None):\n"
        "  if fullname == 'mcp' or fullname.startswith('mcp.') or "
        "fullname.startswith('mcp_security_proxy.guard') or fullname == 'mcp_security_proxy.cli':\n"
        "   raise RuntimeError('UNEXPECTED_HEAVY_IMPORT')\n"
        "sys.meta_path.insert(0, Reject())\n"
        "import mcp_security_proxy.escalation.ui as ui\n"
        "ui.reachable = lambda: []\n",
        encoding="utf-8",
    )
    command = [sys.executable, "-m", "mcp_security_proxy"]
    if entry == "console":
        executable = Path(sys.executable).parent / (
            "mcp-security-proxy.exe" if sys.platform == "win32" else "mcp-security-proxy"
        )
        command = [str(executable)]
    environment = {**os.environ, "PYTHONPATH": str(tmp_path)}
    result = subprocess.run(  # noqa: S603 - fixed test-owned entrypoint and arguments
        [*command, *args],
        env=environment,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert result.returncode == expected
    assert "UNEXPECTED_HEAVY_IMPORT" not in result.stderr
    assert "Traceback" not in result.stderr
