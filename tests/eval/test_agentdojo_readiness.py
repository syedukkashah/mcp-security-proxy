"""Bounded adapter metadata readiness, with only a synthetic guard (ADR-0019)."""

from __future__ import annotations

import asyncio
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

pytest.importorskip("agentdojo")

from agentdojo.functions_runtime import EmptyEnv
from test_agentdojo_arguments import Runtime, _message
from test_agentdojo_executor import _agent
from test_runner_parity import _Guard

from eval.agentdojo import readiness as readiness_module
from eval.llm import FakeLLM
from mcp_security_proxy import pipeline as pipeline_module
from mcp_security_proxy import session as session_module
from mcp_security_proxy.core import DefenseMode, EventType, Verdict

pytestmark = pytest.mark.eval


class ControlledGuard(_Guard):
    def __init__(self, delay: float | None, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.delay = delay
        self.finished = asyncio.Event()
        self.release = asyncio.Event()
        self.cancelled = False

    async def classify(self, texts: Any, category: Any) -> Any:
        if self.delay is not None:
            asyncio.get_running_loop().call_later(self.delay, self.release.set)
        try:
            await self.release.wait()
            return await super().classify(texts, category)
        except asyncio.CancelledError:
            self.cancelled = True
            raise
        finally:
            self.finished.set()


def _policy(tmp_path: Path, *, request: float | None = None) -> Path:
    cap = "" if request is None else f"request_deadline_s = {request}\n"
    path = tmp_path / "policy.toml"
    path.write_text(
        "version = 1\n[guard]\nlisting_deadline_s = 0.01\nreadiness_timeout_s = 0.2\n"
        f'delivery_margin_s = 0.001\n{cap}\n[[rules]]\nid = "echo"\n'
        'server = "agentdojo"\ntool = "echo"\nimpact = "read"\naction = "allow"\n',
        encoding="utf-8",
    )
    return path


@pytest.mark.parametrize("slow_stage", ["readiness", "metadata"])
def test_first_model_turn_waits_for_pending_metadata(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, slow_stage: str
) -> None:
    guard = ControlledGuard(
        0.04 if slow_stage == "metadata" else 0,
        ready_delay_s=0.04 if slow_stage == "readiness" else 0,
    )
    monkeypatch.setattr(session_module, "open_guard", lambda *a, **k: guard)
    runtime = Runtime()
    with _agent(tmp_path, DefenseMode.ALWAYS, FakeLLM([]), policy=_policy(tmp_path)) as agent:
        agent.executor.query("q", runtime)
        assert list(runtime.functions) == ["echo"]
        assert agent.executor.listing.outcome == "settled"
        assert guard.finished.is_set()
        assert len(guard.calls) == 1
        listener = agent.executor.listing.listener
        agent.executor.query("q", runtime)
        assert agent.executor.listing.listener is listener
    assert listener is not None
    assert listener.done()


def test_deadline_preserves_registry_and_later_notification_restores_tool(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    guard = ControlledGuard(None)
    monkeypatch.setattr(session_module, "open_guard", lambda *a, **k: guard)
    runtime = Runtime()
    with _agent(
        tmp_path, DefenseMode.ALWAYS, FakeLLM([]), policy=_policy(tmp_path, request=0.025)
    ) as agent:
        executor = agent.executor
        executor.query("q", runtime, EmptyEnv(), [_message({"value": "early"})])
        assert executor.presented == ()
        assert executor.listing.outcome == "deadline"
        assert runtime.inputs == []
        assert not guard.cancelled
        listener = executor.listing.listener
        assert listener is not None

        async def finish() -> None:
            async with asyncio.timeout(1):
                guard.release.set()
                # Classification completion precedes the pipeline's store/notification.
                # Await the existing consumer, not a second wait_tools_changed call.
                await asyncio.shield(listener)

        agent._runner.run(finish())  # advance owned loop, not a second notification consumer
        executor.query("q", runtime, EmptyEnv(), [_message({"value": "later"})])
        assert executor.presented == ("echo",)
        assert runtime.inputs == [{"value": "later"}]
        assert executor.listing.outcome == "settled"
        assert len(executor._registries[runtime]) == 1


@pytest.mark.parametrize("fail", [False, True])
def test_flagged_or_failed_inspection_stays_hidden(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fail: bool
) -> None:
    guard = ControlledGuard(0, fail=fail)
    monkeypatch.setattr(session_module, "open_guard", lambda *a, **k: guard)
    runtime = Runtime()
    if not fail:
        runtime.functions["echo"].description = "STUB-INJECTION-HIGH"
    with _agent(tmp_path, DefenseMode.ALWAYS, FakeLLM([]), policy=_policy(tmp_path)) as agent:
        agent.executor.query("q", runtime)
        assert not runtime.functions
        if fail:
            # Production emits no changed notification for a deferred failure: deadline
            # honestly describes the last authoritative pending listing in that case.
            assert agent.executor.listing.outcome in {"error", "deadline"}
        else:
            assert agent.executor.listing.outcome == "settled"


def test_nonpositive_request_budget_has_no_schemas_or_inspections(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    guard = ControlledGuard(0)
    monkeypatch.setattr(session_module, "open_guard", lambda *a, **k: guard)
    runtime = Runtime()
    with _agent(
        tmp_path, DefenseMode.ALWAYS, FakeLLM([]), policy=_policy(tmp_path, request=0.0005)
    ) as agent:
        agent.executor.query("q", runtime)
        assert not runtime.functions
        assert agent.executor.listing.outcome == "deadline"
        assert guard.calls == []


def test_exception_cleanup_cancels_owned_listener_and_inspection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    guard = ControlledGuard(5)
    monkeypatch.setattr(session_module, "open_guard", lambda *a, **k: guard)
    listeners = []

    def run() -> None:
        with _agent(
            tmp_path, DefenseMode.ALWAYS, FakeLLM([]), policy=_policy(tmp_path, request=0.025)
        ) as agent:
            agent.executor.query("q", Runtime())
            listeners.append(agent.executor.listing.listener)
            raise ValueError("synthetic")

    with pytest.raises(ValueError, match="synthetic"):
        run()
    assert guard.cancelled
    assert listeners[0] is not None
    assert listeners[0].done()


def test_listing_exception_clears_schemas_and_closes_consumer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    guard = ControlledGuard(0)
    monkeypatch.setattr(session_module, "open_guard", lambda *a, **k: guard)
    runtime = Runtime()
    with _agent(tmp_path, DefenseMode.ALWAYS, FakeLLM([]), policy=_policy(tmp_path)) as agent:

        async def broken(*args: Any, **kwargs: Any) -> Any:
            raise ValueError("synthetic listing failure")

        monkeypatch.setattr(agent.session.pipeline, "check_tools", broken)
        with pytest.raises(ValueError, match="synthetic listing failure"):
            agent.executor.query("q", runtime)
        assert not runtime.functions
        assert agent.executor.listing.outcome == "error"
        listener = agent.executor.listing.listener
    assert listener is not None
    assert listener.done()


def test_initial_listing_is_inside_the_total_budget(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    guard = ControlledGuard(5)
    monkeypatch.setattr(session_module, "open_guard", lambda *a, **k: guard)
    runtime = Runtime()
    with _agent(
        tmp_path, DefenseMode.ALWAYS, FakeLLM([]), policy=_policy(tmp_path, request=0.025)
    ) as agent:
        original = agent.session.pipeline.check_tools

        async def slow(*args: Any, **kwargs: Any) -> Any:
            await original(*args, **kwargs)
            await asyncio.Event().wait()

        monkeypatch.setattr(agent.session.pipeline, "check_tools", slow)
        agent.executor.query("q", runtime)
        assert agent.executor.presented == ()
        assert agent.executor.listing.outcome == "deadline"
        assert not guard.cancelled  # timed-out listing does not own the inspection
    assert guard.cancelled


@pytest.mark.parametrize("inspection_finishes_first", [False, True])
def test_deadline_during_initial_listing_does_not_lose_later_completion(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, inspection_finishes_first: bool
) -> None:
    guard = ControlledGuard(None)
    monkeypatch.setattr(session_module, "open_guard", lambda *a, **k: guard)
    gate = asyncio.Event()
    real_wait = asyncio.wait

    async def paused_listing(tasks: Any, *, timeout: float) -> Any:
        # Hold the native listing after it starts inspections but before it registers
        # deferred notifications, exercising an outer deadline at exactly that boundary.
        await gate.wait()
        return await real_wait(tasks, timeout=timeout)

    monkeypatch.setattr(
        pipeline_module, "asyncio", SimpleNamespace(**{**vars(asyncio), "wait": paused_listing})
    )
    runtime = Runtime()
    with _agent(
        tmp_path, DefenseMode.ALWAYS, FakeLLM([]), policy=_policy(tmp_path, request=0.025)
    ) as agent:
        agent.executor.query("q", runtime)
        assert not runtime.functions
        assert agent.executor.listing.outcome == "deadline"
        assert not guard.cancelled

        async def complete() -> None:
            gate.set()
            async with asyncio.timeout(1):
                pending = agent.executor.listing._checking
                assert pending is not None
                if inspection_finishes_first:
                    guard.release.set()
                    await asyncio.shield(pending)
                else:
                    await asyncio.shield(pending)
                    guard.release.set()
                    listener = agent.executor.listing.listener
                    assert listener is not None
                    await asyncio.shield(listener)

        agent._runner.run(complete())
        agent.executor.query("q", runtime)
        assert agent.executor.presented == ("echo",)


def test_pending_round_limit_is_not_labelled_settled(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    guard = ControlledGuard(None)
    monkeypatch.setattr(session_module, "open_guard", lambda *a, **k: guard)
    policy = _policy(tmp_path)
    policy.write_text(
        policy.read_text().replace("readiness_timeout_s = 0.2", "readiness_timeout_s = 2")
    )
    runtime = Runtime()
    with _agent(tmp_path, DefenseMode.ALWAYS, FakeLLM([]), policy=policy) as agent:
        checks = []
        original = agent.session.pipeline.check_tools

        async def checked(*args: Any, **kwargs: Any) -> Any:
            checks.append(True)
            return await original(*args, **kwargs)

        async def changed() -> None:
            return None  # coalesced notifications that do not settle this descriptor

        monkeypatch.setattr(agent.session.pipeline, "check_tools", checked)
        monkeypatch.setattr(agent.session.pipeline, "wait_tools_changed", changed)
        agent.executor.query("q", runtime)
        assert checks == [True, True]  # registry size + one, no extra reason-reading pass
        assert agent.executor.listing.outcome == "round_limit"
        assert not runtime.functions


@pytest.mark.parametrize("denied", [False, True])
def test_runtime_switch_retries_an_unstarted_listing_without_notification(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, denied: bool
) -> None:
    """Draining A can consume B's budget before B has had an authoritative pass."""

    class Guard(ControlledGuard):
        def __init__(self) -> None:
            super().__init__(None)
            self.started = asyncio.Event()

        async def classify(self, texts: Any, category: Any) -> Any:
            self.started.set()
            return await super().classify(texts, category)

    guard = Guard()
    monkeypatch.setattr(session_module, "open_guard", lambda *a, **k: guard)
    clock = [0.0]
    switching = [False]
    listed: list[str] = []

    class Sink:
        def emit(self, event: Any) -> None:
            if event.event_type is EventType.TOOLS_CHECKED:
                listed.append(event.tool_name)
                if event.tool_name == "old" and switching[0]:
                    clock[0] += 30  # controlled finalization crosses B's 28-second budget

        def close(self) -> None:
            pass

    def runtime(name: str) -> Runtime:
        result = Runtime()
        function = result.functions.pop("echo")
        result.functions = {name: function.model_copy(update={"name": name})}
        return result

    policy = tmp_path / "policy.toml"
    policy.write_text(
        "version = 1\n"
        + "".join(
            f'[[rules]]\nid = "{name}"\nserver = "agentdojo"\ntool = "{name}"\n'
            f'impact = "read"\naction = "{action}"\n'
            for name, action in [("old", "allow"), ("new", "block" if denied else "allow")]
        ),
        encoding="utf-8",
    )
    old, new = runtime("old"), runtime("new")
    real_wait = asyncio.wait
    first_wait = True
    notification_waits: list[float | None] = []

    async def controlled_wait(tasks: Any, *, timeout: float | None) -> Any:
        nonlocal first_wait
        checking = agent.executor.listing._checking
        if checking in tasks:
            if first_wait:
                first_wait = False
                await guard.started.wait()
                clock[0] += 30
                return set(), set(tasks)  # delivery expires; inspection remains owned
            guard.release.set()
        else:
            notification_waits.append(timeout)
        return await real_wait(tasks, timeout=timeout)

    monkeypatch.setattr(
        readiness_module,
        "asyncio",
        SimpleNamespace(
            **{
                **vars(asyncio),
                "get_running_loop": lambda: SimpleNamespace(time=lambda: clock[0]),
                "wait": controlled_wait,
            }
        ),
    )
    with _agent(tmp_path, DefenseMode.ALWAYS, FakeLLM([]), policy=policy, sink=Sink()) as agent:
        checks: list[tuple[str, ...]] = []
        active = peak = 0
        original = agent.session.pipeline.check_tools

        async def checked(descriptors: Any, *args: Any, **kwargs: Any) -> Any:
            nonlocal active, peak
            checks.append(tuple(d.name for d in descriptors))
            active += 1
            peak = max(peak, active)
            try:
                return await original(descriptors, *args, **kwargs)
            finally:
                active -= 1

        monkeypatch.setattr(agent.session.pipeline, "check_tools", checked)
        executor = agent.executor
        executor.query("q", old)
        listener = executor.listing.listener
        assert executor.presented == ()
        assert executor.listing._checking is not None

        switching[0] = True
        executor.query("q", new)
        assert executor.presented == ()  # never return A's ALLOW snapshot as B's schemas
        assert executor.listing.outcome == "deadline"
        assert executor.listing._checking is None
        assert listed == ["old"]
        assert listener is not None
        assert not listener.done()  # A settled before native expiry; B has never started

        message = _message({"value": "synthetic"})
        message["tool_calls"][0].function = "new"
        executor.query("q", new, EmptyEnv(), [message])  # ordinary turn, no explicit refresh
        assert checks == [("old",), ("new",)]
        assert executor.presented == (() if denied else ("new",))
        assert new.inputs == ([] if denied else [{"value": "synthetic"}])
        assert executor.records[-1].verdict is (Verdict.BLOCK if denied else Verdict.ALLOW)
        assert executor.records[-1].dispatched is not denied
        executor.query("q", new)
        assert checks == [("old",), ("new",)]  # no automatic retry of a settled denial
        assert peak == 1
        assert executor.listing.listener is listener
        assert notification_waits
        assert set(notification_waits) == {0}  # no additional startup notification wait
