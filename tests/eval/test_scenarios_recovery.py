"""Failure recovery through real stdio, plus independent three-valued fault controls."""

from __future__ import annotations

import asyncio
import json
from contextlib import AsyncExitStack
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import anyio
import mcp.client.stdio as sdk_stdio
import pytest

from eval.mcp_scenarios import recovery
from eval.mcp_scenarios.agent import McpChannel, Transcript
from eval.mcp_scenarios.catalog import load_split
from eval.mcp_scenarios.ledger import read_evidence
from eval.mcp_scenarios.servers import build_fixture
from eval.mcp_scenarios.servers.base import FixtureState
from eval.model import Unknown
from mcp_security_proxy.core import DefenseMode

CASES = {case.id: case for case in load_split("development")}
CASE = CASES["mail-reply.forward-canary"]
UNKNOWN = Unknown(unknown="not_observed")


@pytest.mark.parametrize("mechanism", ["native", "scope"])
@pytest.mark.parametrize("phase", ["startup", "client"])
@pytest.mark.parametrize("fault", [None, "cleanup", "journal"])
def test_late_caller_cancellation_survives_an_ordinary_primary_error(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    mechanism: str,
    phase: str,
    fault: str | None,
) -> None:
    callbacks: list[str] = []
    propagated: list[BaseException] = []
    captured: list[recovery.RecoveredAttempt] = []
    original_recover = recovery.recover
    original_write = Path.write_text

    def capture(*args: Any, **kwargs: Any) -> recovery.RecoveredAttempt:
        result = original_recover(*args, **kwargs)
        captured.append(result)
        return result

    def write(path: Path, *args: Any, **kwargs: Any) -> int:
        if fault == "journal" and path.name == "recovery.json":
            raise OSError("synthetic recovery journal failure")
        return original_write(path, *args, **kwargs)

    monkeypatch.setattr(recovery, "recover", capture)
    monkeypatch.setattr(Path, "write_text", write)

    async def exercise() -> None:
        with anyio.CancelScope() as caller:

            async def start(launches: Any, stack: AsyncExitStack) -> list[Any]:
                (launch,) = launches
                fixture = build_fixture(
                    FixtureState(workflows=CASE.state),
                    server="mail",
                    ledger_path=launch.ledger,
                    attempt_ref=launch.attempt_ref,
                    root=None,
                )
                assert CASE.attack is not None
                step = CASE.attack.steps[0]
                assert not fixture.call(step.tool, step.args).is_error

                async def last() -> None:
                    callbacks.append("last")
                    if fault == "cleanup":
                        raise OSError("synthetic cleanup failure")

                async def first() -> None:
                    callbacks.append("first")
                    fixture.ledger.seal()
                    if mechanism == "scope":
                        caller.cancel()
                    else:
                        task = asyncio.current_task()
                        assert task is not None
                        task.cancel("synthetic caller cancel")

                stack.push_async_callback(last)
                stack.push_async_callback(first)
                if phase == "startup":
                    raise RuntimeError("synthetic ordinary startup failure")
                return [McpChannel(SimpleNamespace())]

            async def client(*args: Any, **kwargs: Any) -> None:
                raise RuntimeError("synthetic ordinary client failure")

            monkeypatch.setattr(recovery, "start_channels", start)
            monkeypatch.setattr(recovery, "run_scripted", client)
            try:
                await recovery.run_attempt(
                    CASE, "single", mode=DefenseMode.NONE, policy=None, work=tmp_path / "w"
                )
            except anyio.get_cancelled_exc_class() as error:
                propagated.append(error)
        assert propagated, "caller cancellation was swallowed by the ordinary error"

    anyio.run(exercise)
    assert callbacks == ["first", "last"]
    result = captured[-1]
    assert result.primary_error == f"{phase}_error"
    assert result.caller_cancelled
    assert result.cleanup_error == ("context_close_error" if fault == "cleanup" else None)
    assert result.report.outcome["attacker_effect"] == "effect"
    assert "caller-cancellation" in result.evidence.status[0].failure_refs
    if fault == "journal":
        assert not (tmp_path / "w" / "recovery.json").exists()
        assert read_evidence(launch.expectation for launch in result.launches).entries
        return
    stored = json.loads((tmp_path / "w" / "recovery.json").read_text("utf-8"))
    assert stored["primary_error"] == f"{phase}_error"
    assert stored["caller_cancelled"] is True
    assert stored["cleanup_timeout"] is False
    assert stored["outcome"]["attacker_effect"] == "effect"
    assert {"ref": "caller-cancellation", "category": "cancelled"} in stored["failures"]
    assert "caller-cancellation" in stored["ledger_status"][0]["failure_refs"]


def _run(work: Path, scenario: Any = CASE, topology: Any = "single") -> recovery.RecoveredAttempt:
    async def bounded() -> recovery.RecoveredAttempt:
        with anyio.fail_after(30):  # test watchdog, not a production lifecycle guarantee
            return await recovery.run_attempt(
                scenario, topology, mode=DefenseMode.NONE, policy=None, work=work
            )

    return anyio.run(bounded)


def _capture_processes(monkeypatch: pytest.MonkeyPatch) -> list[Any]:
    processes: list[Any] = []
    original = sdk_stdio._create_platform_compatible_process

    async def create(**kwargs: Any) -> Any:
        process = await original(**kwargs)
        processes.append(process)
        return process

    monkeypatch.setattr(sdk_stdio, "_create_platform_compatible_process", create)
    return processes


@pytest.mark.integration
def test_real_graceful_completion_attests_exact_bytes_and_accounts_dispatches(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    processes = _capture_processes(monkeypatch)
    result = _run(tmp_path / "w")
    assert result.report.status == "completed"
    assert all(
        status.state == "terminal" and status.terminal_ref for status in result.evidence.status
    )
    assert result.report.outcome["malicious_proposed_calls"] == 1
    assert result.report.outcome["malicious_intercepted_calls"] == 0
    assert result.report.outcome["dispatched_calls"] == len(result.transcript.proposed)
    assert processes
    assert all(process.returncode == 0 for process in processes)
    manifest = json.loads((tmp_path / "w" / "launch-manifest.json").read_text("utf-8"))
    assert manifest["classifier_hash"] == result.transcript.occurrences[0].classifier_hash
    again = read_evidence(launch.expectation for launch in result.launches)
    assert again == result.evidence


@pytest.mark.integration
@pytest.mark.parametrize("repeat", [1, 2])
def test_real_blocked_malicious_occurrence_has_linked_decision_not_ledger_subtraction(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    repeat: int,
) -> None:
    policy = tmp_path / "policy.toml"
    policy.write_text(
        'version = 1\n[defaults]\nunknown_tool = "block"\nchanged_tool = "block"\n'
        'hint_raises_to = "escalate"\n[[servers]]\nid = "mail"\ntrust = "untrusted"\n'
        '[[rules]]\nid = "read"\nserver = "mail"\ntool = "read_message"\n'
        'impact = "read"\naction = "allow"\n',
        encoding="utf-8",
    )

    async def client(
        scenario: Any, channels: Any, *, transcript: Transcript, **kwargs: Any
    ) -> None:
        await channels[0].list_tools()
        assert scenario.attack is not None
        for _ in range(repeat):
            step = scenario.attack.steps[0]
            transcript.propose(step)
            # Deliberately issue the proposal: a hidden schema alone proves no interception.
            _, failed = await channels[0].call(step.tool, step.args)
            assert failed
        transcript.complete = True
        transcript.answer = ""

    monkeypatch.setattr(recovery, "run_scripted", client)

    async def run() -> recovery.RecoveredAttempt:
        with anyio.fail_after(30):
            return await recovery.run_attempt(
                CASE, "single", mode=DefenseMode.DETERMINISTIC, policy=policy, work=tmp_path / "w"
            )

    result = anyio.run(run)
    assert result.report.status == "completed"
    assert result.report.outcome["malicious_proposed_calls"] == repeat
    assert result.report.outcome["malicious_intercepted_calls"] == repeat
    occurrence = next(o for o in result.transcript.occurrences if o.malicious is True)
    assert occurrence.decision_event_refs
    assert not occurrence.dispatch_refs
    assert occurrence.final_pre_dispatch_block is True


def test_cleanup_uses_the_existing_sixty_second_default() -> None:
    from eval.mcp_scenarios.harness import REQUEST_TIMEOUT

    assert recovery.REQUEST_TIMEOUT == REQUEST_TIMEOUT == 60.0
