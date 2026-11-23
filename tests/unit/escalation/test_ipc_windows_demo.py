"""Exercise the owner handoff helpers without a second account or real data."""

from __future__ import annotations

import json
import os
import secrets
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

from mcp_security_proxy.escalation.ipc_windows import PIPE_PREFIX, WindowsAccess, WindowsPipe

pytestmark = [pytest.mark.integration, pytest.mark.skipif(os.name != "nt", reason="Windows proof")]
FIXTURES = Path(__file__).resolve().parents[2] / "fixtures"
STARTUP_TIMEOUT_S = 60.0
PROBE_TIMEOUT_S = 15.0
_READY = "IPC_PROBE ready"


def _run_probe(
    command: list[str],
    capture_dir: Path,
    *,
    startup_timeout_s: float = STARTUP_TIMEOUT_S,
    probe_timeout_s: float = PROBE_TIMEOUT_S,
) -> subprocess.CompletedProcess[str]:
    """Bound cold PowerShell/Add-Type separately from the actual raw-access probe.

    Files capture fixture diagnostics without waiting for EOF on output pipes
    potentially inherited by compiler children. Only stdin is a pipe. A timeout
    fails, kills and reaps our process; it never skips, retries or loosens checks.
    """
    stdout_path, stderr_path = capture_dir / "probe.stdout", capture_dir / "probe.stderr"

    def captured() -> tuple[str, str]:
        return (stdout_path.read_text(errors="replace"), stderr_path.read_text(errors="replace"))

    with stdout_path.open("w") as stdout, stderr_path.open("w") as stderr:
        process = subprocess.Popen(  # noqa: S603 -- trusted fixture command, no shell
            command, stdin=subprocess.PIPE, stdout=stdout, stderr=stderr, text=True
        )
        phase = "startup/compilation"
        try:
            deadline = time.monotonic() + startup_timeout_s
            while True:
                output, errors = captured()
                if _READY in output.splitlines():
                    break
                if process.poll() is not None:
                    raise subprocess.CalledProcessError(process.returncode, command, output, errors)
                if time.monotonic() >= deadline:
                    raise subprocess.TimeoutExpired(command, startup_timeout_s, output, errors)
                time.sleep(0.02)
            phase = "raw access/probe"
            process.communicate("probe\n", timeout=probe_timeout_s)
            output, errors = captured()
            result = subprocess.CompletedProcess(command, process.returncode, output, errors)
            result.check_returncode()
            return result
        except (subprocess.TimeoutExpired, subprocess.CalledProcessError) as error:
            output, errors = captured()
            error.add_note(f"IPC fixture phase: {phase}; stdout={output!r}; stderr={errors!r}")
            raise
        finally:
            if process.poll() is None:
                process.kill()
            process.wait(timeout=5)
            if process.stdin is not None:
                process.stdin.close()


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
            result = _run_probe(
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
                    "-WaitForStart",
                ],
                directory,
            )
    assert result.stdout.splitlines()[:3] == ["IPC_PROBE compiling", _READY, "IPC_PROBE probing"]
    assert "ALLOW pipe: same-user control" in result.stdout
    assert "ALLOW file: same-user control" in result.stdout
    assert "ALLOW directory: same-user control" in result.stdout
    assert "expected results: 3/3" in result.stdout


def _simulated_probe(tmp_path: Path, source: str) -> list[str]:
    script = tmp_path / "simulated_probe.py"
    script.write_text(source, encoding="utf-8")
    return [sys.executable, "-u", str(script)]


def test_cold_start_does_not_spend_probe_deadline(tmp_path: Path) -> None:
    command = _simulated_probe(
        tmp_path,
        """
import sys, time
print('IPC_PROBE compiling', flush=True)
time.sleep(2.1)
print('IPC_PROBE ready', flush=True)
assert sys.stdin.readline() == 'probe\\n'
print('IPC_PROBE probing', flush=True)
print('finished', flush=True)
""",
    )
    result = _run_probe(command, tmp_path, startup_timeout_s=10, probe_timeout_s=2)
    assert result.stdout.endswith("finished\n")


@pytest.mark.parametrize("phase", ["startup", "probe"])
def test_stalled_phase_fails_with_diagnostics_and_reaps_child(
    tmp_path: Path, phase: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    launched: list[subprocess.Popen[str]] = []
    original_popen = subprocess.Popen

    def launch(*args: object, **kwargs: object) -> subprocess.Popen[str]:
        process = original_popen(*args, **kwargs)
        launched.append(process)
        return process

    monkeypatch.setattr(subprocess, "Popen", launch)
    command = _simulated_probe(
        tmp_path,
        f"""
import sys, time
print('IPC_PROBE compiling', flush=True)
if {phase!r} == 'startup':
    time.sleep(10)
print('IPC_PROBE ready', flush=True)
assert sys.stdin.readline() == 'probe\\n'
print('IPC_PROBE probing', flush=True)
time.sleep(10)
""",
    )
    with pytest.raises(subprocess.TimeoutExpired) as error:
        _run_probe(
            command, tmp_path, startup_timeout_s=1 if phase == "startup" else 10, probe_timeout_s=1
        )
    expected = "startup/compilation" if phase == "startup" else "raw access/probe"
    assert expected in error.value.__notes__[0]
    assert "IPC_PROBE compiling" in error.value.__notes__[0]
    assert len(launched) == 1
    assert launched[0].poll() is not None


def test_failed_startup_is_not_retried_or_reported_as_raw_denial(tmp_path: Path) -> None:
    command = _simulated_probe(tmp_path, "print('IPC_PROBE compiling'); raise SystemExit(7)")
    with pytest.raises(subprocess.CalledProcessError) as error:
        _run_probe(command, tmp_path, startup_timeout_s=10)
    assert error.value.returncode == 7
    assert "startup/compilation" in error.value.__notes__[0]
    assert "IPC_PROBE probing" not in error.value.output


def test_powershell_wrong_identity_fails_before_ready(tmp_path: Path) -> None:
    powershell = shutil.which("powershell.exe")
    if powershell is None:
        pytest.skip("PowerShell unavailable for the manual-proof helper control")
    command = [
        powershell,
        "-NoProfile",
        "-NonInteractive",
        "-File",
        str(FIXTURES / "terminal_ipc_probe.ps1"),
        "-Pipe",
        PIPE_PREFIX + secrets.token_hex(16),
        "-File",
        str(tmp_path / "unused.json"),
        "-Directory",
        str(tmp_path),
        "-OwnerSid",
        "S-1-0-0",
        "-SameUserControl",
        "-WaitForStart",
    ]
    with pytest.raises(subprocess.CalledProcessError) as error:
        _run_probe(command, tmp_path)
    assert "Wrong principal" in error.value.stderr
    assert _READY not in error.value.output
    assert "IPC_PROBE probing" not in error.value.output
    assert "ALLOW" not in error.value.output
