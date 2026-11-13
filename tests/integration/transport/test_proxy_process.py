"""The real proxy as an operating-system process: stdout, exit codes and child processes (P2-05).

These tests speak raw newline-delimited JSON-RPC over ``subprocess.Popen`` (``RawProcess``),
because the SDK's ``stdio_client`` hides the exit code, raw stdout and process IDs. The upstream
fixture's PID comes from the ``start`` line of its invocation log.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest
from transport_support import (
    ERAS,
    EXIT_TIMEOUT,
    HANDSHAKE,
    METHOD_NOT_FOUND,
    UPSTREAM_FAILURE_CODE,
    UPSTREAM_FAILURE_MESSAGE,
    ProxyFiles,
    RawProcess,
    fixture_env,
    invocations,
    policy,
    proxy_command,
    starts,
    wait_until_gone,
)

pytestmark = pytest.mark.integration


def _files(tmp_path: Path) -> ProxyFiles:
    return ProxyFiles(tmp_path)


@pytest.mark.parametrize("era", ERAS)
def test_stdout_carries_only_jsonrpc_messages(era: str, tmp_path: Path) -> None:
    files = _files(tmp_path)
    raw = RawProcess(
        files.command("benign", "benign", policy_name="benign"),
        env=fixture_env(files.log),
        stderr=files.errlog,
    )
    try:
        raw.connect(era)
        responses = [
            raw.request("tools/list"),
            raw.request("tools/call", {"name": "read_file", "arguments": {"path": "a"}}),
            raw.request("tools/call", {"name": "delete_file", "arguments": {"path": "a"}}),
            raw.request("resources/list"),
        ]
        if era == HANDSHAKE:
            responses.append(raw.request("ping"))
        assert raw.close_stdin_and_wait() == 0
    finally:
        raw.close()

    assert "result" in responses[0]
    assert responses[1]["result"]["isError"] is False
    assert responses[2]["result"]["isError"] is True
    assert responses[3]["error"]["code"] == METHOD_NOT_FOUND
    assert raw.stdout_lines
    for line in raw.stdout_lines:
        message = json.loads(line)  # every line is one JSON value ...
        assert isinstance(message, dict), line
        assert message.get("jsonrpc") == "2.0", line  # ... and a JSON-RPC message
        assert "id" in message or "method" in message, line


@pytest.mark.parametrize("case", ["missing", "invalid"])
def test_run_refuses_a_missing_or_invalid_policy_before_starting_upstream(
    case: str, tmp_path: Path
) -> None:
    files = _files(tmp_path)
    policy_path = tmp_path / "absent-policy.toml" if case == "missing" else policy("invalid")
    command = proxy_command(
        "benign", "benign", events=files.events, pins=files.pins, policy_path=policy_path
    )
    # A fixed argv (our interpreter, our package, a fixture script), no shell.
    completed = subprocess.run(  # noqa: S603
        command,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        env=fixture_env(files.log),
        timeout=EXIT_TIMEOUT * 2,
        check=False,
    )
    assert completed.returncode == 2, completed.stderr
    assert completed.stdout == b""
    stderr_lines = [line for line in completed.stderr.decode().splitlines() if line.strip()]
    assert len(stderr_lines) == 1, stderr_lines
    assert starts(files.log) == []  # the upstream was never launched
    assert not files.log.exists()


@pytest.mark.parametrize("era", ERAS)
def test_upstream_crash_then_exit_1_after_stdin_closes_without_orphans(
    era: str, tmp_path: Path
) -> None:
    files = _files(tmp_path)
    raw = RawProcess(
        files.command("crashy", "crashy", policy_name="adversarial"),
        env=fixture_env(files.log),
        stderr=files.errlog,
    )
    try:
        raw.connect(era)
        assert "result" in raw.request("tools/list")
        echoed = raw.request("tools/call", {"name": "echo", "arguments": {"text": "x"}})
        assert echoed["result"]["isError"] is False
        crashed = raw.request("tools/call", {"name": "crash", "arguments": {}})
        assert crashed["error"]["code"] == UPSTREAM_FAILURE_CODE
        assert crashed["error"]["message"] == UPSTREAM_FAILURE_MESSAGE
        degraded = raw.request("tools/list")
        assert degraded["error"]["code"] == UPSTREAM_FAILURE_CODE
        assert degraded["error"]["message"] == UPSTREAM_FAILURE_MESSAGE
        assert raw.process.poll() is None  # degraded serving: still running
        assert raw.close_stdin_and_wait() == 1
    finally:
        raw.close()
    assert [c["tool"] for c in invocations(files.log)] == ["echo", "crash"]
    assert wait_until_gone(starts(files.log)[0]["pid"])


@pytest.mark.parametrize("era", ERAS)
def test_stdin_close_stops_proxy_and_upstream(era: str, tmp_path: Path) -> None:
    files = _files(tmp_path)
    raw = RawProcess(
        files.command("benign", "benign", policy_name="benign"),
        env=fixture_env(files.log),
        stderr=files.errlog,
    )
    try:
        raw.connect(era)
        assert "result" in raw.request("tools/list")  # the upstream is up
        (start,) = starts(files.log)
        assert raw.close_stdin_and_wait() == 0
    finally:
        raw.close()
    assert wait_until_gone(start["pid"]), "the upstream outlived the proxy"
