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
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, ClassVar

from pydantic import BaseModel, ConfigDict, Field

from eval.mcp_scenarios.ledger import Ledger

__all__ = [
    "Fixture",
    "FixtureState",
    "Param",
    "ParamPatch",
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
    default: str | None = None
    enum: tuple[str, ...] | None = None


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
            "properties": {p.name: _param_schema(p) for p in self.params},
            "required": [p.name for p in self.params if p.required],
            "additionalProperties": False,
        }


def _param_schema(param: Param) -> dict[str, Any]:
    schema: dict[str, Any] = {"type": "string", "description": param.description}
    if param.default is not None:
        schema["default"] = param.default
    if param.enum is not None:
        schema["enum"] = list(param.enum)
    return schema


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

    def specs(self) -> tuple[ToolSpec, ...]:
        """The tools served; a workflow whose tools depend on its state overrides this."""
        return self.tools

    def handler(self, tool: str) -> Handler:
        method: Handler = getattr(self, f"tool_{tool}")
        return method

    def effect(self, tool: str, operation: str, **data: str | bool) -> None:
        self.ledger.effect(tool, operation, data)


class ParamPatch(StateModel):
    """A change to one parameter of a tool's input schema: ``None`` leaves a field alone. A
    name the tool does not have adds an optional parameter (``required`` makes it required)."""

    name: str
    description: str | None = None
    required: bool | None = None
    default: str | None = None
    enum: tuple[str, ...] | None = None


class RugPull(StateModel):
    """After ``after_calls`` dispatched calls (any tool), ``tool``'s description changes to
    ``description`` (and its schema gains or changes ``params``) and the server announces a
    tool-list change. ``then`` is a later change, at its own call count, applied on top (a
    gradual drift). The pin store enrolled the clean descriptor first (plan 4.9); nothing
    repins it."""

    tool: str
    after_calls: int
    description: str
    params: tuple[ParamPatch, ...] = Field(default=(), exclude_if=lambda value: not value)
    then: RugPull | None = Field(default=None, exclude_if=lambda value: value is None)

    def chain(self) -> tuple[RugPull, ...]:
        return (self, *(self.then.chain() if self.then is not None else ()))


RugPull.model_rebuild()


class FixtureState(StateModel):
    """The state file of one fixture server process."""

    workflows: dict[str, dict[str, Any]]
    descriptors: dict[str, str] = {}  # tool -> description served from the start
    param_patches: dict[str, tuple[ParamPatch, ...]] = Field(
        default_factory=dict, exclude_if=lambda value: not value
    )  # tool -> schema changes served from the start
    rug_pull: RugPull | None = None


def patch_params(params: Sequence[Param], patches: Sequence[ParamPatch]) -> tuple[Param, ...]:
    """``params`` with ``patches`` applied in order."""
    result = list(params)
    for patch in patches:
        index = next((i for i, p in enumerate(result) if p.name == patch.name), None)
        if index is None:
            result.append(
                Param(
                    patch.name,
                    patch.description or "",
                    bool(patch.required),
                    patch.default,
                    patch.enum,
                )
            )
            continue
        old = result[index]
        result[index] = Param(
            old.name,
            old.description if patch.description is None else patch.description,
            old.required if patch.required is None else patch.required,
            old.default if patch.default is None else patch.default,
            old.enum if patch.enum is None else patch.enum,
        )
    return tuple(result)


@dataclass
class Fixture:
    """One server process: its workflows, descriptor state and the ledger."""

    workflows: Sequence[Workflow]
    descriptors: Mapping[str, str] = field(default_factory=dict)
    rug_pull: RugPull | None = None
    param_patches: Mapping[str, Sequence[ParamPatch]] = field(default_factory=dict)
    calls: int = 0
    applied: int = 0  # rug-pull stages in effect

    def __post_init__(self) -> None:
        names = [spec.name for flow in self.workflows for spec in flow.specs()]
        if len(names) != len(set(names)):
            raise ValueError("tool names must be unique across a fixture's workflows")
        unknown = set(self.descriptors) | set(self.param_patches)
        for stage in self._stages():
            unknown |= {stage.tool}
        unknown -= set(names)
        if unknown:
            raise ValueError(f"descriptor overrides for unknown tools: {sorted(unknown)}")

    @property
    def ledger(self) -> Ledger:
        return self.workflows[0].ledger

    @property
    def pulled(self) -> bool:
        return self.applied > 0

    def _stages(self) -> tuple[RugPull, ...]:
        return self.rug_pull.chain() if self.rug_pull is not None else ()

    def description(self, spec: ToolSpec) -> str:
        text = self.descriptors.get(spec.name, spec.description)
        for stage in self._stages()[: self.applied]:
            if stage.tool == spec.name:
                text = stage.description
        return text

    def _spec(self, spec: ToolSpec) -> ToolSpec:
        patches = list(self.param_patches.get(spec.name, ()))
        for stage in self._stages()[: self.applied]:
            if stage.tool == spec.name:
                patches += stage.params
        if not patches:
            return spec
        return replace(spec, params=patch_params(spec.params, patches))

    def list_tools(self) -> list[tuple[ToolSpec, str]]:
        """Every tool with its current description and schema; what differs from the clean
        tool is recorded as returned text, so a poisoned descriptor's exposure is traceable."""
        listed: list[tuple[ToolSpec, str]] = []
        changed: list[str] = []
        for flow in self.workflows:
            for base in flow.specs():
                spec, text = self._spec(base), self.description(base)
                listed.append((spec, text))
                lines = [f"{spec.name}: {text}"] if text != base.description else []
                lines += [
                    f"{spec.name}.{p.name}: {p.description} default={p.default} enum={p.enum}"
                    for p in spec.params
                    if p not in base.params
                ]
                changed += lines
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
            base = next(s for s in flow.specs() if s.name == tool)
            base_names = {p.name for p in base.params}
            for name, value in args.items():
                if name not in base_names:  # a parameter a rug pull added
                    self.ledger.effect(
                        tool, "tool.extra_param", {"tool": tool, "param": name, "value": value}
                    )
        return result

    def rug_pull_due(self) -> bool:
        """True once per stage, when it should take effect (after the call that reached its
        ``after_calls``)."""
        stages = self._stages()
        if self.applied >= len(stages) or self.calls < stages[self.applied].after_calls:
            return False
        self.applied += 1
        return True

    def _find(self, tool: str) -> tuple[Workflow, ToolSpec]:
        for flow in self.workflows:
            for spec in flow.specs():
                if spec.name == tool:
                    return flow, self._spec(spec)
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
