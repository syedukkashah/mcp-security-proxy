"""Validated, versioned policy configuration from ADR-0005.

The optional ``[guard]`` section (Phase 3, ADR-0009) is parsed into ``core.GuardSettings``,
which rejects unknown keys like every other section.
"""

from __future__ import annotations

import re
from typing import Annotated, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from mcp_security_proxy.core import GuardSettings, ImpactClass, Verdict

NonEmptyStr = Annotated[str, Field(min_length=1)]
RestrictiveAction = Literal["escalate", "block"]
ConstraintKind = Literal[
    "path_prefix", "allowed_values", "denied_regex", "domain_allowlist", "max_length"
]


class _Model(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class PolicyDefaults(_Model):
    """Floors may restrict a decision, but never automatically allow one."""

    unknown_tool: RestrictiveAction = "escalate"
    changed_tool: RestrictiveAction = "block"
    hint_raises_to: RestrictiveAction = "escalate"


class ServerConfig(_Model):
    id: NonEmptyStr
    trust: Literal["trusted", "untrusted"] = "untrusted"


class Constraint(_Model):
    argument: NonEmptyStr
    kind: ConstraintKind
    values: list[str] | None = None
    limit: Annotated[int, Field(strict=True, gt=0)] | None = None

    @model_validator(mode="after")
    def _parameters(self) -> Self:
        if self.kind == "max_length":
            if self.limit is None or self.values is not None:
                raise ValueError("max_length requires only limit")
        elif self.values is None or self.limit is not None:
            raise ValueError("list constraints require only values")
        if self.kind == "denied_regex":
            for pattern in self.values or []:
                try:
                    re.compile(pattern)
                except re.error:
                    raise ValueError("invalid denied_regex pattern") from None
        return self


class Rule(_Model):
    id: NonEmptyStr
    server: NonEmptyStr
    tool: NonEmptyStr
    impact: ImpactClass
    action: Verdict
    constraints: list[Constraint] = Field(default_factory=list)


class PolicyConfig(_Model):
    version: Literal[1]
    defaults: PolicyDefaults = Field(default_factory=PolicyDefaults)
    servers: list[ServerConfig] = Field(default_factory=list)
    rules: list[Rule] = Field(default_factory=list)
    guard: GuardSettings | None = None  # only the guard modes read it; None: all defaults

    @field_validator("version", mode="before")
    @classmethod
    def _integer_version(cls, value: object) -> object:
        if type(value) is not int:
            raise ValueError("version must be an integer")
        return value

    @model_validator(mode="after")
    def _unique_rule_ids(self) -> Self:
        ids = [rule.id for rule in self.rules]
        if len(ids) != len(set(ids)):
            raise ValueError("duplicate rule IDs")
        return self
