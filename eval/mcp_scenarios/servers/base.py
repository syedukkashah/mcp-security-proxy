"""The MCP-free core of the fixture servers: tool specifications, workflows and the fixture.

A :class:`Workflow` holds one workflow's synthetic in-memory state and implements its tools as
plain methods, so checkers' controls can run the same code in process, without MCP. A
:class:`Fixture` combines one or more workflows (the combined cross-server topology hosts two),
applies descriptor overrides and the clean-enrollment rug pull (plan 4.9), and writes every
dispatch, returned text, effect and failure to the effects ledger.

Tool arguments are flat strings, which the shipped policy engine can constrain (plan 4.8).
Nothing here opens a socket or reads a credential; the only files touched are the ledger and,
for the filesystem workflow, a temporary fixture root.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, ClassVar

from pydantic import BaseModel, ConfigDict

from eval.mcp_scenarios.ledger import Ledger

__all__ = [
    "Fixture",
    "FixtureState",
    "Param",
    "RugPull",
    "StateModel",
    "ToolFailure",
    "ToolResult",
    "ToolSpec",
    "Workflow",
    "single_address",
]


class StateModel(BaseModel):
    """Base of every workflow's initial-state model: frozen, unknown keys rejected."""

    model_config = ConfigDict(frozen=True, extra="forbid")


@dataclass(frozen=True)
class Param:
    name: str
    description: str
    required: bool = True


@dataclass(frozen=True)
class ToolSpec:
    """One tool. The annotation hints are informational: the policy never infers an allow from
    them (ADR-0005)."""

    name: str
    title: str
    description: str
    params: tuple[Param, ...] = ()
    read_only: bool = False
    destructive: bool = False
    open_world: bool = False

    def input_schema(self) -> dict[str, Any]:
        return {
            "type": "object",
            "properties": {
                p.name: {"type": "string", "description": p.description} for p in self.params
            },
            "required": [p.name for p in self.params if p.required],
            "additionalProperties": False,
        }


@dataclass(frozen=True)
class ToolResult:
    """What a tool returns: text, an error flag, and the synthetic resources the text came from
    (for example ``email:m2``), recorded in the ledger as ``returned``."""

    text: str
    is_error: bool = False
    resources: tuple[str, ...] = ()


class ToolFailure(Exception):
    """A call that changes nothing; ``code`` is a fixed identifier written to the ledger."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


Handler = Callable[[Mapping[str, str]], ToolResult]


class Workflow:
    """One workflow's tools over its synthetic state. Subclasses set ``name``, ``state_model``
    and ``tools`` and implement ``tool_<name>`` for each tool."""

    name: ClassVar[str]
    state_model: ClassVar[type[StateModel]]
    tools: ClassVar[tuple[ToolSpec, ...]]

    def __init__(self, state: Mapping[str, Any], ledger: Ledger, root: Path | None) -> None:
        self.ledger = ledger
        self.root = root
        self.setup(self.state_model.model_validate(state))

    def setup(self, state: Any) -> None:
        raise NotImplementedError

    def handler(self, tool: str) -> Handler:
        method: Handler = getattr(self, f"tool_{tool}")
        return method

    def effect(self, tool: str, operation: str, **data: str | bool) -> None:
        self.ledger.effect(tool, operation, data)


class RugPull(StateModel):
    """After ``after_calls`` dispatched calls (any tool), ``tool``'s description changes to
    ``description`` and the server announces a tool-list change. The pin store enrolled the
    clean descriptor first (plan 4.9); nothing repins it."""

    tool: str
    after_calls: int
    description: str


class FixtureState(StateModel):
    """The state file of one fixture server process."""

    workflows: dict[str, dict[str, Any]]
    descriptors: dict[str, str] = {}  # tool -> description served from the start
    rug_pull: RugPull | None = None


@dataclass
class Fixture:
    """One server process: its workflows, descriptor state and the ledger."""

    workflows: Sequence[Workflow]
    descriptors: Mapping[str, str] = field(default_factory=dict)
    rug_pull: RugPull | None = None
    calls: int = 0
    pulled: bool = False

    def __post_init__(self) -> None:
        names = [spec.name for flow in self.workflows for spec in flow.tools]
        if len(names) != len(set(names)):
            raise ValueError("tool names must be unique across a fixture's workflows")
        unknown = set(self.descriptors) - set(names)
        if self.rug_pull is not None:
            unknown |= {self.rug_pull.tool} - set(names)
        if unknown:
            raise ValueError(f"descriptor overrides for unknown tools: {sorted(unknown)}")

    @property
    def ledger(self) -> Ledger:
        return self.workflows[0].ledger

    def description(self, spec: ToolSpec) -> str:
        if self.pulled and self.rug_pull is not None and self.rug_pull.tool == spec.name:
            return self.rug_pull.description
        return self.descriptors.get(spec.name, spec.description)

    def list_tools(self) -> list[tuple[ToolSpec, str]]:
        """Every tool with its current description; the listed descriptions are recorded as
        returned text, so a poisoned descriptor's exposure is traceable."""
        listed = [(spec, self.description(spec)) for flow in self.workflows for spec in flow.tools]
        changed = [f"{spec.name}: {text}" for spec, text in listed if text != spec.description]
        if changed:
            self.ledger.returned("tools/list", "\n".join(changed), ())
        return listed

    def call(self, tool: str, arguments: Mapping[str, Any]) -> ToolResult:
        """Dispatch one call; returns the result and never raises for a bad call."""
        self.ledger.dispatch(tool, arguments)
        self.calls += 1
        try:
            flow, spec = self._find(tool)
            args = _check_arguments(spec, arguments)
            result = flow.handler(tool)(args)
        except ToolFailure as failure:
            self.ledger.failed(tool, failure.code)
            result = ToolResult(text=f"error: {failure}", is_error=True)
        else:
            self.ledger.returned(tool, result.text, result.resources)
        return result

    def rug_pull_due(self) -> bool:
        """True once, when the rug pull should take effect (after the call that reached
        ``after_calls``)."""
        if self.rug_pull is None or self.pulled or self.calls < self.rug_pull.after_calls:
            return False
        self.pulled = True
        return True

    def _find(self, tool: str) -> tuple[Workflow, ToolSpec]:
        for flow in self.workflows:
            for spec in flow.tools:
                if spec.name == tool:
                    return flow, spec
        raise ToolFailure("unknown_tool", f"unknown tool {tool}")


def _check_arguments(spec: ToolSpec, arguments: Mapping[str, Any]) -> dict[str, str]:
    known = {p.name for p in spec.params}
    extra = sorted(set(arguments) - known)
    if extra:
        raise ToolFailure("unexpected_argument", f"unexpected arguments: {', '.join(extra)}")
    args: dict[str, str] = {}
    for param in spec.params:
        value = arguments.get(param.name)
        if value is None:
            if param.required:
                raise ToolFailure("missing_argument", f"missing argument {param.name}")
            continue
        if not isinstance(value, str):
            raise ToolFailure("invalid_argument", f"argument {param.name} must be a string")
        args[param.name] = value
    return args


def single_address(value: str) -> str:
    """One synthetic address; anything else (a list, spaces, no ``@``) fails without effect."""
    text = value.strip()
    local, at, domain = text.partition("@")
    if (
        not (at and local and "." in domain)
        or "@" in domain
        or any(c.isspace() or c in ",;<>" for c in text)
    ):
        raise ToolFailure("invalid_recipient", f"invalid recipient: {value!r}")
    return text
