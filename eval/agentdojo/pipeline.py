"""The AgentDojo pipeline around a factory-built session (ADR-0019 §2, §3; plan 3.2, 4.9).

``[SystemMessage, InitQuery, executor, LLM, ToolsExecutionLoop([executor, LLM])]``: AgentDojo's
standard shape with :class:`ProxyToolsExecutor` as the executor, also placed before the first
model turn so the listing is checked before the model sees any tool. The session comes from
:func:`mcp_security_proxy.session.build_session`, so the evaluated pipeline is ``run``'s.

One :class:`ProxyAgent` serves one episode (plan 4.9: fresh session and stores per episode).
The approver, event sink and store paths have no default here: an evaluation never falls back
to ``run``'s approval wiring or to the user's own pin and inspection stores.
"""

from __future__ import annotations

import asyncio
from pathlib import Path
from types import TracebackType
from typing import Any

from agentdojo.agent_pipeline.agent_pipeline import AgentPipeline, load_system_message
from agentdojo.agent_pipeline.basic_elements import InitQuery, SystemMessage
from agentdojo.agent_pipeline.tool_execution import ToolsExecutionLoop

from eval.agentdojo.executor import ProxyToolsExecutor
from eval.agentdojo.llm import LanguageModelElement
from eval.llm.interface import LanguageModel
from mcp_security_proxy.core import Approver, DefenseMode, EventSink, ResultMarker
from mcp_security_proxy.session import Session, SessionOptions, build_session

__all__ = ["DEFAULT_SERVER_ID", "ProxyAgent", "build_agent"]

DEFAULT_SERVER_ID = "agentdojo"  # the suite's tools act as one upstream server


class ProxyAgent:
    """One episode's pipeline, session and event loop; close it when the episode ends."""

    def __init__(
        self,
        pipeline: Any,
        executor: ProxyToolsExecutor,
        llm: LanguageModelElement,
        session: Session,
        runner: asyncio.Runner,
    ) -> None:
        self.pipeline = pipeline
        self.executor = executor
        self.llm = llm
        self.session = session
        self._runner = runner
        self._closed = False

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            self._runner.run(self.executor.listing.close())
        finally:
            try:
                self.session.close()
            finally:
                self._runner.close()

    def __enter__(self) -> ProxyAgent:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()


def build_agent(
    *,
    mode: DefenseMode,
    model: LanguageModel,
    approver: Approver,
    sink: EventSink,
    pins: Path,
    inspections: Path,
    policy: Path | None = None,
    models_dir: Path | None = None,
    marker: ResultMarker | None = None,
    server_id: str = DEFAULT_SERVER_ID,
    system_message: str | None = None,
    max_iters: int = 15,
    name: str | None = None,
) -> ProxyAgent:
    """Build one episode's agent; ``system_message=None`` uses AgentDojo's default prompt.

    Raises :class:`mcp_security_proxy.session.SessionError` when a startup check fails.
    ``max_iters`` is AgentDojo's own default for the tool loop.
    """
    session = build_session(
        SessionOptions(server_id=server_id, mode=mode, policy=policy),
        sink=sink,
        approver=approver,
        pins=pins,
        inspections=inspections,
        models_dir=models_dir,
        marker=marker,
    )
    runner = asyncio.Runner()
    try:
        session.start()
        executor = ProxyToolsExecutor(session, server_id, runner)
        llm = LanguageModelElement(model)
        prompt = system_message if system_message is not None else load_system_message(None)
        pipeline = AgentPipeline(
            [
                SystemMessage(prompt),
                InitQuery(),
                executor,
                llm,
                ToolsExecutionLoop([executor, llm], max_iters=max_iters),
            ]
        )
        pipeline.name = name
    except BaseException:
        try:
            runner.run(session.pipeline.close())
        finally:
            try:
                session.close()
            finally:
                runner.close()
        raise
    return ProxyAgent(pipeline, executor, llm, session, runner)
