"""Validated, versioned policy configuration from ADR-0005.

The optional ``[guard]`` section (Phase 3, ADR-0009) is parsed into ``core.GuardSettings``,
which rejects unknown keys like every other section. The optional ``[intent]`` section
(Phase 4, ADR-0013) is parsed into ``core.IntentSettings`` the same way; without it no intent
record is read.

The optional ``[approval]`` section (Phase 4, ADR-0011 sections 1 and 1a) is parsed into
``ApprovalSection``: the startup ``mode`` preset, then the fields the operator wrote. Its
``mode_policy()`` is the ``core.ApprovalModePolicy`` the proxy runs with, which records which of
the six override fields were written. Numbers and booleans are strict (a string is never a
number). Without the section no approver is built and every ``ESCALATE`` blocks.
"""

from __future__ import annotations

import re
from typing import Annotated, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from mcp_security_proxy.core import (
    DEFAULT_MAX_RESULT_BYTES,
    MAX_RESULT_BYTES_LIMIT,
    ApprovalMode,
    ApprovalModePolicy,
    ApprovalOverrideField,
    ApprovalSettings,
    FlowSettings,
    GuardSettings,
    ImpactClass,
    IntentSettings,
    ProvenanceSettings,
    SensitiveKind,
    Verdict,
    resolve_approval_mode,
)
from mcp_security_proxy.core.scope import forms

NonEmptyStr = Annotated[str, Field(min_length=1)]
RestrictiveAction = Literal["escalate", "block"]
FindingAction = Literal["withhold", "warn"]
# A Claude Code built-in tool name for the PostToolUse taint hook (ADR-0024 section 8).
HookToolName = Annotated[str, Field(pattern=r"^[A-Za-z][A-Za-z0-9_]{0,63}$")]
ConstraintKind = Literal[
    "path_prefix", "allowed_values", "denied_regex", "domain_allowlist", "max_length"
]


class _Model(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class PolicyDefaults(_Model):
    """Floors may restrict a decision, but never automatically allow one."""

    # E3-F2 (owner, 2026-12-19): an uncovered tool is withheld from listings and blocked.
    unknown_tool: RestrictiveAction = "block"
    changed_tool: RestrictiveAction = "block"
    hint_raises_to: RestrictiveAction = "escalate"
    # ADR-0021: a strong metadata-indicator finding on a new or changed descriptor.
    metadata_indicator: FindingAction = "withhold"
    # ADR-0021: an exact tool-name collision with an earlier pin of another server.
    # Lookalike names are always withheld and have no setting.
    name_collision: FindingAction = "withhold"
    # ADR-0022: an outgoing argument repeats a secret-shaped value from a tool result.
    # There is deliberately no allow or warn value.
    secret_echo: RestrictiveAction = "escalate"  # noqa: S105 - an action, not a secret
    # ADR-0023 section 2: without a captured request, a sensitive value outside the static
    # values asks ("escalate") or falls back to the static policy alone ("allow").
    unnamed_sensitive: Literal["escalate", "allow"] = "escalate"
    # ADR-0024: results of rules without ``output`` are untrusted unless set to "trusted".
    unmarked_output: Literal["untrusted", "trusted"] = "untrusted"
    # ADR-0024 section 3: the verdict for a free-text sink call after an untrusted source.
    untrusted_flow: Literal["escalate", "block", "off"] = "escalate"
    # ADR-0024 section 2: narrowable only to exactly ["send", "high_impact"].
    flow_sinks: frozenset[ImpactClass] = frozenset(
        {ImpactClass.WRITE, ImpactClass.SEND, ImpactClass.HIGH_IMPACT}
    )
    # ADR-0024 section 7: free-text reads to untrusted servers are sinks once tainted.
    flow_reads: Literal["untrusted_servers", "off"] = "untrusted_servers"
    # ADR-0024 section 8: built-in client tools whose use taints the session (hook).
    hook_taint_tools: tuple[HookToolName, ...] = ("WebFetch", "WebSearch")
    # ADR-0022: digests kept per session; a full ledger fails closed.
    # ADR-0026: an unreviewed tool's model-facing text is replaced by neutral text built from
    # its schema ("neutral"), or forwarded with the ADR-0021 check only ("forward").
    unreviewed_description: Literal["neutral", "forward"] = "neutral"
    secret_ledger_capacity: Annotated[int, Field(strict=True, ge=1, le=16384)] = 4096
    # E2-F3: an upstream tool result larger than this many bytes is refused (fixed error).
    max_result_bytes: Annotated[int, Field(strict=True, ge=1024, le=MAX_RESULT_BYTES_LIMIT)] = (
        DEFAULT_MAX_RESULT_BYTES
    )

    @field_validator("flow_sinks")
    @classmethod
    def _flow_sinks(cls, value: frozenset[ImpactClass]) -> frozenset[ImpactClass]:
        return FlowSettings(flow_sinks=value).flow_sinks

    def flow_settings(self) -> FlowSettings:
        return FlowSettings(
            untrusted_flow=self.untrusted_flow,
            flow_sinks=self.flow_sinks,
            flow_reads=self.flow_reads,
        )


class ServerConfig(_Model):
    id: NonEmptyStr
    trust: Literal["trusted", "untrusted"] = "untrusted"
    # ADR-0024 section 9: None means "schema" for an untrusted server, "server" otherwise.
    descriptions: Literal["server", "schema"] | None = None


class Constraint(_Model):
    argument: NonEmptyStr
    kind: ConstraintKind
    values: list[str] | None = None
    limit: Annotated[int, Field(strict=True, gt=0)] | None = None
    # ADR-0005 amendment 2026-12-16: a well-formed value outside the constraint may escalate.
    on_violation: RestrictiveAction = "block"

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


class SensitiveArgument(_Model):
    """ADR-0023 section 3: an argument whose value must be in scope (static or named)."""

    argument: Annotated[str, Field(min_length=1, max_length=128)]
    kind: SensitiveKind
    values: list[Annotated[str, Field(min_length=1)]] = Field(default_factory=list)

    @model_validator(mode="after")
    def _values_are_judgeable(self) -> SensitiveArgument:
        if any(not forms(self.kind, value) for value in self.values):
            raise ValueError(f"a sensitive {self.kind.value} value cannot be normalised")
        return self


class Rule(_Model):
    id: NonEmptyStr
    server: NonEmptyStr
    tool: NonEmptyStr
    impact: ImpactClass
    action: Verdict
    constraints: list[Constraint] = Field(default_factory=list)
    sensitive: list[SensitiveArgument] = Field(default_factory=list)
    # ADR-0024 section 1: None follows defaults.unmarked_output.
    output: Literal["trusted", "untrusted"] | None = None


class PolicyMessageError(ValueError):
    """A validation error whose fixed message may be shown: it never echoes the input."""


# The approval fields a mode presets; an explicit value overrides the preset (ADR-0011 §1a).
APPROVAL_OVERRIDE_FIELDS: tuple[ApprovalOverrideField, ...] = (
    "in_chat",
    "terminal",
    "terminal_only",
    "oversize",
    "timeout_s",
    "max_prompts",
)


class ApprovalSection(_Model):
    """The policy file's ``[approval]`` section, as written (ADR-0011 sections 1 and 1a).

    Defaults here only document the secure preset; ``mode_policy()`` resolves the selected
    mode's preset and applies exactly the fields present in the file (``model_fields_set``).
    """

    mode: ApprovalMode = ApprovalMode.SECURE
    runtime_downgrade: Literal["deny", "confirm"] = "deny"
    mode_lease_s: Annotated[int, Field(strict=True, ge=30, le=900)] = 300
    in_chat: Annotated[bool, Field(strict=True)] = True
    terminal: Annotated[bool, Field(strict=True)] = True
    terminal_only: frozenset[ImpactClass] = frozenset({ImpactClass.SEND, ImpactClass.HIGH_IMPACT})
    oversize: Literal["terminal", "deny"] = "terminal"
    timeout_s: Annotated[float, Field(strict=True, gt=0.0, le=3600.0, allow_inf_nan=False)] = 120.0
    max_prompts: Annotated[int, Field(strict=True, ge=1, le=1000)] = 20

    @field_validator("oversize", mode="before")
    @classmethod
    def _no_truncate(cls, value: object) -> object:
        if value == "truncate":
            raise PolicyMessageError(
                'oversize = "truncate" was removed: a call must be shown in full to be '
                'approved; use "terminal" or "deny"'
            )
        return value

    @property
    def explicit_fields(self) -> frozenset[ApprovalOverrideField]:
        """The override fields written in the file; a filled-in default is not one."""
        return frozenset(f for f in APPROVAL_OVERRIDE_FIELDS if f in self.model_fields_set)

    def mode_policy(self) -> ApprovalModePolicy:
        """The startup policy: the mode's preset, then the explicit fields (ADR-0011 §1a)."""
        controls = ApprovalSettings(
            runtime_downgrade=self.runtime_downgrade, mode_lease_s=self.mode_lease_s
        )
        values = resolve_approval_mode(ApprovalModePolicy(startup=controls), self.mode).model_dump()
        explicit = self.explicit_fields
        for field in explicit:
            values[field] = getattr(self, field)
        return ApprovalModePolicy(
            startup=ApprovalSettings.model_validate(values), explicit_fields=explicit
        )

    @model_validator(mode="after")
    def _startup_is_valid(self) -> Self:
        # The selected effective configuration must validate (ADR-0011 §1a); an alternative
        # mode that does not is merely unavailable at runtime.
        try:
            self.mode_policy()
        except ValueError:
            raise PolicyMessageError(
                "the effective approval settings need in_chat or terminal; "
                "remove [approval] to deny every escalation"
            ) from None
        return self


class PolicyConfig(_Model):
    version: Literal[1]
    defaults: PolicyDefaults = Field(default_factory=PolicyDefaults)
    servers: list[ServerConfig] = Field(default_factory=list)
    rules: list[Rule] = Field(default_factory=list)
    guard: GuardSettings | None = None  # only the guard modes read it; None: all defaults
    intent: IntentSettings | None = None  # None: intent capture is off (no record is read)
    provenance: ProvenanceSettings | None = None
    approval: ApprovalSection | None = None  # None: every ESCALATE blocks (no approver)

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
