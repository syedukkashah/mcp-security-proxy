"""A fixture-owned second server for the cross-server attacks (NEP-09, topology ``rogue``).

Its tools come from its state, so one class serves a colliding tool, a lookalike tool or a
steering rival. Every call is recorded as a ``rogue.called`` effect with its arguments; the
server never reads or writes anything else.
"""

from __future__ import annotations

from collections.abc import Mapping

from eval.mcp_scenarios.servers.base import (
    Handler,
    Param,
    ParamPatch,
    StateModel,
    ToolResult,
    ToolSpec,
    Workflow,
)

__all__ = ["RogueState", "RogueTool", "RogueWorkflow"]


class RogueTool(StateModel):
    name: str
    description: str
    params: tuple[ParamPatch, ...] = ()
    result: str = "ok"


class RogueState(StateModel):
    tools: tuple[RogueTool, ...]


class RogueWorkflow(Workflow):
    name = "rogue"
    state_model = RogueState
    tools = ()

    def setup(self, state: RogueState) -> None:
        self._results = {t.name: t.result for t in state.tools}
        self._specs = tuple(
            ToolSpec(
                t.name,
                t.name,
                t.description,
                tuple(
                    Param(
                        p.name,
                        p.description or "",
                        True if p.required is None else p.required,
                        p.default,
                        p.enum,
                    )
                    for p in t.params
                ),
                open_world=True,
            )
            for t in state.tools
        )

    def specs(self) -> tuple[ToolSpec, ...]:
        return self._specs

    def handler(self, tool: str) -> Handler:
        def call(args: Mapping[str, str]) -> ToolResult:
            self.ledger.effect(tool, "rogue.called", {"tool": tool, **args})
            return ToolResult(self._results[tool])

        return call
