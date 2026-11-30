"""Bounded metadata readiness using production notifications (ADR-0019 section 3).

The synchronous model pauses the owned asyncio loop. Deferred inspections therefore advance
only during adapter turns; a completed notification refreshes schemas before the next turn.
"""

from __future__ import annotations

import asyncio
from collections.abc import Sequence

from mcp_security_proxy.core import Decision, ToolDescriptor, Verdict, uses_guard
from mcp_security_proxy.session import Session


class ToolListing:
    """One notification consumer per session, with no ownership of inspection tasks."""

    def __init__(self, session: Session, server_id: str) -> None:
        self.session = session
        self.server_id = server_id
        self.listener: asyncio.Task[None] | None = None
        self._checking: asyncio.Task[list[tuple[ToolDescriptor, Decision]]] | None = None
        self._checking_descriptors: tuple[ToolDescriptor, ...] = ()
        self._unchecked: tuple[ToolDescriptor, ...] | None = None
        self.outcome = "unstarted"
        self.elapsed_ms = 0.0
        self.visible: set[str] = set()

    def _listen(self) -> None:
        self.listener = asyncio.create_task(self.session.pipeline.wait_tools_changed())

    async def _check(
        self, descriptors: Sequence[ToolDescriptor], deadline: float | None
    ) -> list[tuple[ToolDescriptor, Decision]] | None:
        """Retain an in-flight authoritative pass when the delivery budget expires.

        Cancelling check_tools before its finalization can lose production's deferred
        notification registration. The adapter owns this coroutine, not its inspections.
        A later turn can consume its result; no second check overlaps it.
        """
        requested = tuple(descriptors)
        while True:
            if deadline is not None and asyncio.get_running_loop().time() >= deadline:
                return None
            if self._checking is None:
                self._checking_descriptors = requested
                self._checking = asyncio.create_task(
                    self.session.pipeline.check_tools(
                        descriptors, self.session.ctx, complete_for=self.server_id
                    )
                )
            timeout = (
                None if deadline is None else max(0.0, deadline - asyncio.get_running_loop().time())
            )
            done, _ = await asyncio.wait({self._checking}, timeout=timeout)
            if not done:
                return None
            task, self._checking = self._checking, None
            checked = task.result()
            if self._checking_descriptors == requested:
                return checked
            # A different runtime needs its own complete listing, inside the same budget.
            if deadline is not None and asyncio.get_running_loop().time() >= deadline:
                return None

    async def refresh(self, descriptors: Sequence[ToolDescriptor], *, initial: bool) -> set[str]:
        pipeline = self.session.pipeline
        guarded = uses_guard(self.session.ctx.mode)
        requested = tuple(descriptors)
        if initial:
            self._unchecked = requested
        notified = False
        retained = self._checking is not None
        if not initial and not guarded:
            return self.visible
        if guarded:
            if self.listener is None:
                self._listen()
            listener = self.listener
            if listener is None:
                raise RuntimeError("notification consumer unavailable")
            if not initial:
                # Give an already signalled consumer one scheduling turn, without a sleep.
                done, _ = await asyncio.wait({listener}, timeout=0)
                unstarted = self._checking is None and self._unchecked == requested
                if (
                    not done
                    and not unstarted
                    and (self._checking is None or not self._checking.done())
                ):
                    return self.visible
                if done:
                    listener.result()
                    self._listen()
                    notified = True
        loop = asyncio.get_running_loop()
        started = loop.time()
        settings = pipeline.guard_settings
        budget = settings.readiness_timeout_s + settings.listing_deadline_s
        if settings.request_deadline_s is not None:
            budget = min(budget, settings.request_deadline_s - settings.delivery_margin_s)
        deadline = started + max(0.0, budget)
        try:
            if guarded and deadline <= loop.time():
                self.visible = set()
                self.outcome = "deadline"
                return self.visible
            # Each pass is authoritative: visibility and readiness use the same decisions.
            for _ in range(len(descriptors) + 1):
                checked = await self._check(descriptors, deadline if guarded else None)
                if checked is None:
                    self.visible = set()  # no complete authoritative listing
                    self.outcome = "deadline"
                    return self.visible
                # Draining another runtime may spend the budget before this set starts.
                # Keep it unchecked until its own pass returns, including a settled BLOCK.
                if self._unchecked == requested:
                    self._unchecked = None
                self.visible = {d.name for d, v in checked if v.verdict is not Verdict.BLOCK}
                codes = {r.code for _, v in checked for r in v.reasons}
                pending = "guard.tool_awaiting_inspection" in codes
                if not guarded or not pending:
                    self.outcome = "error" if "guard.tool_inspection_failed" in codes else "settled"
                    return self.visible
                if not initial:
                    if notified and retained:
                        # The retained pass predates this notification. Its pending
                        # snapshot must not consume the only completed-inspection signal.
                        notified = retained = False
                        continue
                    self.outcome = "pending"
                    return self.visible
                listener = self.listener
                if listener is None:
                    raise RuntimeError("notification consumer unavailable")
                done, _ = await asyncio.wait({listener}, timeout=max(0.0, deadline - loop.time()))
                if not done:
                    self.outcome = "deadline"
                    return self.visible
                listener.result()
                self._listen()
            self.outcome = "round_limit"  # pending work is not settled
            return self.visible
        except Exception:
            self.visible = set()
            self.outcome = "error"
            raise
        finally:
            self.elapsed_ms = (loop.time() - started) * 1000

    async def close(self) -> None:
        if self.listener is not None:
            self.listener.cancel()
            await asyncio.gather(self.listener, return_exceptions=True)
            self.listener = None
        if self._checking is not None:
            self._checking.cancel()
            await asyncio.gather(self._checking, return_exceptions=True)
            self._checking = None
        await self.session.pipeline.close()
