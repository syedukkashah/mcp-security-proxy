"""The in-process path: a factory-built session checked in the transport's order (ADR-0019 §3).

The in-process track has no MCP transport, so this module drives the session the way
``transport/server_side.py`` does, with the SDK-free ``marking`` functions: listings go
through ``check_tools``; a call through ``check_call``, and only an allowed call runs; its
result is prepared (converted and marked; in guard modes a guard candidate is selected first)
before one ``check_result``, and only an allowed result is released. Reply rebuilding with MCP
SDK types, the removal of binary duplicates and upstream readiness waits stay in the transport;
the parity test (plan 3.2) compares the two paths' decisions.
"""

from __future__ import annotations

import time
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass

from mcp_security_proxy.core import (
    Decision,
    EventType,
    ToolCall,
    ToolDescriptor,
    ToolResult,
    Verdict,
    marks_results,
    uses_guard,
)
from mcp_security_proxy.marking import prepare_result, select_guard_candidate
from mcp_security_proxy.pipeline import TransportBlock
from mcp_security_proxy.session import Session

__all__ = ["BLOCKED_TEXT", "WITHHELD_TEXT", "Delivery", "InProcessProxy"]

# Fixed texts, never derived from the call or the result.
BLOCKED_TEXT = "The proxy blocked this tool call."
WITHHELD_TEXT = "The proxy withheld this tool result."


@dataclass(frozen=True)
class Delivery:
    """What the agent receives for one call, and the deciding event's decision."""

    released: bool
    texts: tuple[str, ...]
    decision: Decision


class InProcessProxy:
    """One server's session; the caller supplies the tools and runs allowed calls."""

    def __init__(self, session: Session, server_id: str) -> None:
        self._session = session
        self._server_id = server_id

    async def list_tools(self, descriptors: Sequence[ToolDescriptor]) -> list[ToolDescriptor]:
        """The complete current listing of the server; returns the tools shown to the agent."""
        session = self._session
        checked = await session.pipeline.check_tools(
            list(descriptors), session.ctx, complete_for=self._server_id
        )
        return [
            descriptor for descriptor, decision in checked if decision.verdict is not Verdict.BLOCK
        ]

    async def call(
        self,
        tool_name: str,
        arguments: dict[str, object],
        run: Callable[[ToolCall], Awaitable[ToolResult]],
    ) -> Delivery:
        session = self._session
        pipeline, ctx = session.pipeline, session.ctx
        received_at = time.monotonic()
        call = ToolCall(server_id=self._server_id, tool_name=tool_name, arguments=arguments)  # type: ignore[arg-type]
        if uses_guard(ctx.mode):
            decision = await pipeline.check_call(call, ctx, received_at=received_at)
        else:
            decision = await pipeline.check_call(call, ctx)
        if decision.verdict is not Verdict.ALLOW:
            return Delivery(False, (BLOCKED_TEXT,), decision)
        result = await run(call)
        marker = session.marker
        if not marks_results(ctx.mode):
            decision = await pipeline.check_result(call, result, ctx)
            texts = tuple(item.text for item in result.items if item.text is not None)
        elif uses_guard(ctx.mode):
            try:  # as the transport: a preparation failure withholds the result
                candidate = select_guard_candidate(
                    result,
                    max_chars=pipeline.max_candidate_chars,
                    non_text=pipeline.guard_settings.non_text,
                )
                if marker is None or marker.would_withhold(candidate.result):
                    raise ValueError("candidate cannot be marked faithfully")
                marked = marker(candidate.result, server_id=self._server_id, tool_name=tool_name)
            except Exception:
                return await self._marking_failed(call, result)
            decision = await pipeline.check_result(
                call,
                result,
                ctx,
                notes=candidate.notes,
                inspected=candidate.result,
                synthesized=candidate.synthesized,
            )
            texts = tuple(item.text for item in marked.items if item.text is not None)
        else:
            try:
                if marker is None:  # pragma: no cover - the factory marks in every marking mode
                    raise ValueError("no marker")
                prepared = prepare_result(
                    result, marker, server_id=self._server_id, tool_name=tool_name
                )
            except Exception:
                return await self._marking_failed(call, None)
            decision = await pipeline.check_result(call, result, ctx, notes=prepared.notes)
            texts = tuple(item.text for item in prepared.result.items if item.text is not None)
        if decision.verdict is not Verdict.ALLOW:
            return Delivery(False, (WITHHELD_TEXT,), decision)
        return Delivery(True, texts, decision)

    async def _marking_failed(self, call: ToolCall, original: ToolResult | None) -> Delivery:
        decision = await self._session.pipeline.record_transport_block(
            TransportBlock.MARKING_FAILURE,
            EventType.RESULT_CHECKED,
            self._server_id,
            call.tool_name,
            self._session.ctx,
            original=original,
            call_id=call.call_id,
        )
        return Delivery(False, (WITHHELD_TEXT,), decision)
