"""Importing the guard package (and the CLI) never imports the model runtime (plan 4.3)."""

from __future__ import annotations

import json
import subprocess
import sys

RUNTIME = ["torch", "transformers", "huggingface_hub", "safetensors", "tokenizers"]

_PROBE = """
import json, sys
import mcp_security_proxy.guard
import mcp_security_proxy.guard.doctor, mcp_security_proxy.guard.download
import mcp_security_proxy.guard.transformers_backend, mcp_security_proxy.guard.validate
import mcp_security_proxy.cli
print(json.dumps(sorted(m for m in sys.modules if m.split(".")[0] in RUNTIME)))
"""


def test_importing_the_guard_package_does_not_import_the_runtime() -> None:
    code = f"RUNTIME = {RUNTIME!r}\n{_PROBE}"
    completed = subprocess.run(  # noqa: S603 - the current interpreter, fixed code
        [sys.executable, "-c", code], capture_output=True, text=True, check=False, timeout=120
    )
    assert completed.returncode == 0, completed.stderr
    assert json.loads(completed.stdout) == []
