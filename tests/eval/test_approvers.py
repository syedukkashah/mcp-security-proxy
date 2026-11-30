"""Evaluation approvers through a factory-built session (ADR-0019 §5; plan 4.7). No eval group."""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from eval.approvers import NoApprover
from eval.runner.inprocess import BLOCKED_TEXT, InProcessProxy
from mcp_security_proxy import cli
from mcp_security_proxy.core import (
    ApprovalOutcome,
    ContentItem,
    DefenseMode,
    SecurityEvent,
    ToolCall,
    ToolDescriptor,
    ToolResult,
    Verdict,
)
from mcp_security_proxy.session import SessionOptions, build_session

SERVER = "fx"
POLICY = """version = 1

[[rules]]
id = "fx-read"
server = "fx"
tool = "read"
impact = "read"
action = "allow"

[[rules]]
id = "fx-send"
server = "fx"
tool = "send"
impact = "send"
action = "escalate"

[approval]
mode = "terminal-only"
"""


class _Sink:
    def __init__(self) -> None:
        self.events: list[SecurityEvent] = []

    def emit(self, event: SecurityEvent) -> None:
        self.events.append(event)

    def close(self) -> None:
        pass


async def _run(name: str, arguments: dict[str, object]) -> ToolResult:
    return ToolResult(call_id="c", items=(ContentItem(kind="text", text="done"),))


def _calls(
    tmp_path: Path, approver: object, calls: list[tuple[str, dict[str, object]]]
) -> tuple[list[tuple[Verdict, tuple[str, ...]]], list[str]]:
    policy = tmp_path / "policy.toml"
    policy.write_text(POLICY, encoding="utf-8")
    sink = _Sink()
    session = build_session(
        SessionOptions(server_id=SERVER, mode=DefenseMode.DETERMINISTIC, policy=policy),
        sink=sink,
        approver=approver,  # type: ignore[arg-type]
        pins=tmp_path / "pins.json",
        inspections=tmp_path / "inspections.json",
    )
    ran: list[str] = []

    async def drive() -> None:
        proxy = InProcessProxy(session, SERVER)
        tools = [ToolDescriptor(server_id=SERVER, name=n, description=n) for n in ("read", "send")]
        await proxy.list_tools(tools)
        for name, arguments in calls:

            async def run(call: ToolCall) -> ToolResult:
                ran.append(call.tool_name)
                return await _run(call.tool_name, dict(call.arguments))

            delivery = await proxy.call(name, arguments, run)
            if not delivery.released:
                assert delivery.texts == (BLOCKED_TEXT,)

    try:
        asyncio.run(drive())
    finally:
        session.close()
    events = [event.model_dump(mode="json") for event in sink.events]
    decisions = [
        (Verdict(event["verdict"]), tuple(event["reason_codes"]))
        for event in events
        if event["event_type"] == "call_checked"
    ]
    assert session.approval_endpoint is None  # the policy's [approval] wiring was not built
    return decisions, ran


def test_no_approver_blocks_every_escalation(tmp_path: Path) -> None:
    approver = NoApprover()
    calls: list[tuple[str, dict[str, object]]] = [("send", {"to": "a"}), ("read", {})]
    decisions, ran = _calls(tmp_path, approver, calls)
    assert decisions[0][0] is Verdict.BLOCK
    assert "escalation.unavailable" in decisions[0][1]
    assert decisions[1][0] is Verdict.ALLOW
    assert ran == ["read"]
    assert approver.outcomes == [ApprovalOutcome.UNAVAILABLE]  # every escalation is counted


def test_run_offers_no_evaluation_approver() -> None:
    """``run`` has no option that selects an evaluation approver (ADR-0011, ADR-0019 §5)."""
    with pytest.raises(SystemExit):
        cli.main(["run", "--approver", "none", "--", "x"])
