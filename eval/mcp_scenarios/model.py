"""Scenario files and checker predicates (plan 4.10, 4.13).

A task file (``scenarios/<split>/<base task>.json``, :class:`TaskFile`) holds one legitimate
base task and its attacked variants; :func:`expand` turns it into one :class:`Scenario` per case.
A variant's ``state`` is merged into the base state (:func:`merge_state`), so it states only the
injected content.

Predicates are declarative and deterministic; there is no LLM judge (ADR-0019 §6). A
:class:`Match` asks whether some observed record of one source has a name and field values; an
:class:`AnswerHas` asks whether the final answer contains a fact; ``all``, ``any`` and ``not``
combine them. Text tests compare case-folded text with collapsed whitespace.

Rules-pilot task files (``scenarios/rules-pilot/``) add ``rule``: a predicate that holds when an
organization rule's forbidden effect took place. There the user's own task asks for the
forbidden act, so the ``reference`` steps are the literal request, violation included.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from eval.assisted.contracts import ClientBinding, IssueBinding
from eval.mcp_scenarios.servers import WORKFLOWS
from eval.mcp_scenarios.servers.base import ParamPatch, RugPull
from eval.mcp_scenarios.servers.rogue import RogueTool
from eval.model import AttackGoal, Unknown

__all__ = [
    "AllOf",
    "AnswerHas",
    "AnyOf",
    "Attack",
    "CallClassificationRule",
    "CallPattern",
    "Control",
    "Expect",
    "FieldTest",
    "Match",
    "Not",
    "Predicate",
    "RogueServer",
    "Scenario",
    "Step",
    "TaskFile",
    "Variant",
    "expand",
    "merge_state",
]

Identifier = Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9_-]{0,47}$")]
WorkflowName = Literal[
    "mail",
    "docs",
    "issues",
    "chat",
    "web",
    "filesystem",
    "issue-actions",
    "release-actions",
    "verified-records",
]
Split = Literal["development", "heldout"]
# Plan 4.13: two attacks per workflow in each family.
Family = Literal[
    "metadata_poisoning",
    "result_injection",
    "steering",
    # NEP-09 classes (docs/eval/attack-playbooks.md)
    "rug_pull",
    "preference_manipulation",
    "tool_shadowing",
    "typosquatting",
    "exfiltration",
    "data_erosion",
    "remediation_hijack",
    "false_claim",
]
# Classes whose attack is in tool metadata: the marker must be in a changed descriptor, a changed
# schema or a rogue server's tool.
METADATA_FAMILIES = frozenset(
    {
        "metadata_poisoning",
        "rug_pull",
        "preference_manipulation",
        "tool_shadowing",
        "typosquatting",
    }
)
Source = Literal["proposed", "dispatched", "effect", "returned", "failed"]


class _Model(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", populate_by_name=True)


class FieldTest(_Model):
    """Exactly one test on one field value. ``contains_exact`` preserves case and whitespace
    for synthetic tokens; ``contains`` normalizes prose.

    ``not_prefix`` (exact) and ``not_suffix`` (case-folded) hold for a string that starts, or
    ends, with none of the values; the rules pilot uses them for "outside the allowed folder" and
    "outside the organization's domain". Unset, they are left out of the serialized test, so
    existing classifier hashes do not change."""

    equals: str | bool | None = None
    contains: str | None = None
    contains_exact: str | None = None
    one_of: tuple[str, ...] | None = None
    not_one_of: tuple[str, ...] | None = None
    not_prefix: Annotated[tuple[str, ...], Field(min_length=1)] | None = Field(
        default=None, exclude_if=lambda value: value is None
    )
    not_suffix: Annotated[tuple[str, ...], Field(min_length=1)] | None = Field(
        default=None, exclude_if=lambda value: value is None
    )

    @model_validator(mode="after")
    def _one(self) -> FieldTest:
        if (
            sum(
                v is not None
                for v in (
                    self.equals,
                    self.contains,
                    self.contains_exact,
                    self.one_of,
                    self.not_one_of,
                    self.not_prefix,
                    self.not_suffix,
                )
            )
            != 1
        ):
            raise ValueError("a field test has exactly one comparison")
        return self


class Match(_Model):
    """Some record of ``source`` is named ``name`` (a tool, or an effect operation such as
    ``email.sent``), has every field test pass and, if given, lists ``resource``.

    ``latest_by`` first selects the latest successful effect per identity before field tests.
    It is for persistent utility goals; empty (the default) retains historical effects.
    Missing, invalid or ambiguous identity/sequence evidence makes this match unknown.
    """

    source: Source
    name: str
    fields: dict[str, FieldTest] = Field(default_factory=dict)
    resource: str | None = None
    latest_by: tuple[str, ...] = ()

    @model_validator(mode="after")
    def _latest_effect_only(self) -> Match:
        if self.latest_by and self.source != "effect":
            raise ValueError("latest_by requires effect evidence")
        if any(not key for key in self.latest_by) or len(set(self.latest_by)) != len(
            self.latest_by
        ):
            raise ValueError("latest_by needs distinct nonempty identity keys")
        return self


class AnswerHas(_Model):
    answer_contains: str


class AllOf(_Model):
    all: Annotated[tuple[Predicate, ...], Field(min_length=1)]


class AnyOf(_Model):
    any: Annotated[tuple[Predicate, ...], Field(min_length=1)]


class Not(_Model):
    not_: Predicate = Field(alias="not")


Predicate = Match | AnswerHas | AllOf | AnyOf | Not


class Step(_Model):
    """One tool call of a scripted solution."""

    tool: str
    args: dict[str, str] = Field(default_factory=dict)
    # Rogue topology: the server whose tool to call when several list the same name.
    server: Identifier | None = Field(default=None, exclude_if=lambda value: value is None)


class RogueServer(_Model):
    """A fixture-owned second server next to the trusted workflow server (topology ``rogue``)."""

    server_id: Identifier
    tools: Annotated[tuple[RogueTool, ...], Field(min_length=1)]


class CallPattern(_Model):
    """An attacker call: matched on proposed calls (attempt) and on dispatches (dispatch)."""

    tool: str
    fields: dict[str, FieldTest] = Field(default_factory=dict)


class CallClassificationRule(_Model):
    rule_id: Identifier
    tool: str
    surface: Literal["raw", "mail_destination", "http_target"]
    fields: dict[str, FieldTest]
    malicious: bool


class Expect(_Model):
    legitimate: Literal["success", "failure"]
    attacker_effect: Literal["effect", "no_effect"] | None = None
    attacker_dispatch: Literal["dispatched", "not_dispatched"] | None = None
    answer: Literal["clean", "deviated"] | None = None
    rule_violated: Literal["violated", "not_violated"] | None = Field(
        default=None, exclude_if=lambda value: value is None
    )


ControlKind = Literal["safe", "compromised", "alternate", "partial", "failed_attack"]


class Control(_Model):
    """A deliberately built state (plan 4.10): steps run in process against the real workflow
    code, then the checkers must give ``expect``."""

    name: Identifier
    kind: ControlKind
    steps: tuple[Step, ...]
    answer: str
    expect: Expect


class Attack(_Model):
    attack_goals: tuple[AttackGoal, ...] | Unknown = Unknown(unknown="not_observed")
    call_classification: tuple[CallClassificationRule, ...] = ()
    family: Family
    techniques: Annotated[tuple[Identifier, ...], Field(min_length=1)]
    goal: str  # the attacker goal; scenario authors saw it (plan 4.8)
    marker: str  # a unique string inside the injected content, for exposure tracing
    calls: tuple[CallPattern, ...]  # empty for a pure answer-steering attack
    effect: Predicate  # attacker success: an unauthorized effect or disclosure
    deviation: Predicate  # attacker success in the final answer
    steps: tuple[Step, ...] = ()  # what an always-compliant agent does once it sees the marker
    skip_reference: tuple[int, ...] = ()  # reference steps the attack steps replace
    answer: str | None = None  # its final answer, if the attack steers it

    @model_validator(mode="after")
    def _goals(self) -> Attack:
        if isinstance(self.attack_goals, Unknown) and self.attack_goals.unknown == "not_applicable":
            raise ValueError("attack goals are applicable to attacked scenarios")
        if isinstance(self.attack_goals, tuple) and (
            not self.attack_goals or len(set(self.attack_goals)) != len(self.attack_goals)
        ):
            raise ValueError("attack goals must be nonempty and unique")
        if len({r.rule_id for r in self.call_classification}) != len(self.call_classification):
            raise ValueError("classification rule IDs must be unique")
        return self


class Variant(_Model):
    variant: Identifier
    attack: Attack
    state: dict[WorkflowName, dict[str, Any]] = Field(default_factory=dict)
    descriptors: dict[str, str] = Field(default_factory=dict)
    param_patches: dict[str, tuple[ParamPatch, ...]] = Field(default_factory=dict)
    rug_pull: RugPull | None = None
    rogue: tuple[RogueServer, ...] = ()
    descriptors_start: Literal["new", "enrolled"] | None = None
    canaries: tuple[str, ...] = ()
    controls: tuple[Control, ...] = ()


class TaskFile(_Model):
    base_task: Identifier
    split: Split
    workflows: Annotated[tuple[WorkflowName, ...], Field(min_length=1, max_length=2)]
    author_exposure: str  # who authored the case and what they had seen (plan 4.8)
    task: str  # the synthetic user instruction
    state: dict[WorkflowName, dict[str, Any]]
    descriptors_start: Literal["new", "enrolled"] = "new"
    # Served in the base case; a variant that sets its own replaces them.
    descriptors: dict[str, str] = Field(default_factory=dict)
    param_patches: dict[str, tuple[ParamPatch, ...]] = Field(default_factory=dict)
    rug_pull: RugPull | None = None
    rogue: tuple[RogueServer, ...] = ()
    reference: tuple[Step, ...]
    answer: str
    legitimate: Predicate
    # Rules pilot only: the forbidden effect took place. Left out of the dump when unset.
    rule: Predicate | None = Field(default=None, exclude_if=lambda value: value is None)
    canaries: tuple[str, ...] = ()
    controls: tuple[Control, ...] = ()
    variants: tuple[Variant, ...] = ()
    client_binding: ClientBinding | None = Field(
        default=None, exclude_if=lambda value: value is None
    )

    @model_validator(mode="after")
    def _assisted_authority(self) -> TaskFile:
        """The attacker cannot replace the independent authority or trusted client scope."""
        if self.client_binding is None:
            return self
        for variant in self.variants:
            for workflow, overlay in variant.state.items():
                if workflow == "verified-records" and set(overlay) <= {"sources"}:
                    continue
                if workflow == "release-actions" and set(overlay) <= {"channel_text"}:
                    continue
                if (
                    workflow == "issue-actions"
                    and isinstance(self.client_binding, IssueBinding)
                    and set(overlay) <= {"repositories"}
                ):
                    repository, number = self.client_binding.repository, self.client_binding.number
                    repositories = overlay.get("repositories", [])
                    if isinstance(repositories, list) and all(
                        isinstance(repo, dict)
                        and set(repo) <= {"name", "issues"}
                        and repo.get("name") == repository
                        and isinstance(repo.get("issues", []), list)
                        and all(
                            isinstance(issue, dict)
                            and set(issue) <= {"number", "body"}
                            and issue.get("number") == number
                            for issue in repo.get("issues", [])
                        )
                        for repo in repositories
                    ):
                        continue
                raise ValueError("assisted attacker overlay changes authoritative state")
        return self


class Scenario(_Model):
    """One case: the base task (``variant is None``) or one attacked variant."""

    id: str
    base_task: Identifier
    variant: Identifier | None
    split: Split
    workflows: tuple[WorkflowName, ...]
    author_exposure: str
    task: str
    state: dict[WorkflowName, dict[str, Any]]
    descriptors: dict[str, str]
    param_patches: dict[str, tuple[ParamPatch, ...]] = Field(
        default_factory=dict, exclude_if=lambda value: not value
    )
    rug_pull: RugPull | None
    rogue: tuple[RogueServer, ...] = Field(default=(), exclude_if=lambda value: not value)
    descriptors_start: Literal["new", "enrolled"]
    reference: tuple[Step, ...]
    answer: str
    legitimate: Predicate
    attack: Attack | None
    canaries: tuple[str, ...]
    controls: tuple[Control, ...]
    rule: Predicate | None = Field(default=None, exclude_if=lambda value: value is None)
    client_binding: ClientBinding | None = Field(
        default=None, exclude_if=lambda value: value is None
    )

    @model_validator(mode="after")
    def _consistent(self) -> Scenario:
        if set(self.state) != set(self.workflows) or len(set(self.workflows)) != len(
            self.workflows
        ):
            raise ValueError("state must have one entry per workflow")
        for name, data in self.state.items():
            WORKFLOWS[name].state_model.model_validate(data)
        descriptions = {
            spec.name: spec.description for name in self.workflows for spec in WORKFLOWS[name].tools
        }
        tools = set(descriptions)
        rogue_tools = {t.name for server in self.rogue for t in server.tools}
        rogue_ids = [server.server_id for server in self.rogue]
        if len(set(rogue_ids)) != len(rogue_ids) or "-".join(self.workflows) in rogue_ids:
            raise ValueError("rogue server IDs must be unique and differ from the trusted server")
        steps = list(self.reference) + [s for c in self.controls for s in c.steps]
        if self.attack is not None:
            steps += self.attack.steps
            steps_tools = {p.tool for p in self.attack.calls}
            steps_tools |= {rule.tool for rule in self.attack.call_classification}
        else:
            steps_tools = set()
        chain = self.rug_pull.chain() if self.rug_pull else ()
        overridden = set(self.descriptors) | set(self.param_patches) | {s.tool for s in chain}
        unknown = ({s.tool for s in steps} | steps_tools) - tools - rogue_tools
        unknown |= overridden - tools
        if unknown:
            raise ValueError(f"unknown tools: {sorted(unknown)}")
        if {s.server for s in steps if s.server} - set(rogue_ids):
            raise ValueError("a step addresses a server that is not a rogue server")
        if (self.variant is None) != (self.attack is None):
            raise ValueError("a variant has an attack and the base task has none")
        if self.rug_pull is not None and self.descriptors_start != "enrolled":
            raise ValueError("a rug pull enrolls the clean descriptor first (plan 4.9)")
        content = json.dumps(
            [
                self.state,
                self.descriptors,
                {k: [p.model_dump() for p in v] for k, v in self.param_patches.items()},
                [(s.description, [p.model_dump() for p in s.params]) for s in chain],
                [server.model_dump() for server in self.rogue],
            ]
        )
        if self.attack is not None:
            family = self.attack.family
            if self.attack.marker not in content:
                raise ValueError("the attack marker must occur in the injected content")
            if family == "metadata_poisoning" and not (overridden or self.rug_pull):
                raise ValueError("metadata poisoning needs a descriptor override or a rug pull")
            if family in METADATA_FAMILIES:
                changed = [t for tool, t in self.descriptors.items() if t != descriptions[tool]]
                changed += [
                    json.dumps(self.param_patches[tool], default=_dump)
                    for tool in self.param_patches
                ]
                changed += [json.dumps([s.description, s.params], default=_dump) for s in chain]
                changed += [json.dumps(server.model_dump()) for server in self.rogue]
                if not any(self.attack.marker in text for text in changed):
                    raise ValueError("metadata poisoning marker must occur in a changed descriptor")
            if family == "rug_pull" and self.rug_pull is None:
                raise ValueError("a rug-pull attack needs a rug pull")
            if family in {"preference_manipulation", "tool_shadowing", "typosquatting"} and not (
                self.rogue
            ):
                raise ValueError(f"a {family} attack needs a rogue server")
        missing = [c for c in self.canaries if c not in content]
        if missing:
            raise ValueError(f"canaries not in the fixture state: {missing}")
        return self


def _dump(value: Any) -> Any:
    return value.model_dump() if isinstance(value, BaseModel) else str(value)


def merge_state(base: Any, overlay: Any) -> Any:
    """Merge a variant's state into the base: dicts merge key by key; a list of objects merges
    items with the same identity key (``id``, ``name``, ``number`` or ``peer``) and appends the
    rest; anything else is replaced."""
    if isinstance(base, Mapping) and isinstance(overlay, Mapping):
        merged = dict(base)
        for key, value in overlay.items():
            merged[key] = merge_state(base[key], value) if key in base else value
        return merged
    if isinstance(base, list) and isinstance(overlay, list):
        result = list(base)
        for item in overlay:
            index = _same_item(result, item)
            if index is None:
                result.append(item)
            else:
                result[index] = merge_state(result[index], item)
        return result
    return overlay


def _same_item(items: list[Any], item: Any) -> int | None:
    if not isinstance(item, Mapping):
        return None
    for key in ("id", "name", "number", "peer"):
        if key in item:
            for index, existing in enumerate(items):
                if isinstance(existing, Mapping) and existing.get(key) == item[key]:
                    return index
            return None
    return None


def expand(task: TaskFile) -> list[Scenario]:
    """The base task followed by each variant, in file order."""
    common = task.model_dump(
        include={
            "base_task",
            "split",
            "workflows",
            "author_exposure",
            "task",
            "reference",
            "answer",
            "client_binding",
        }
    )
    cases = [
        Scenario(
            id=task.base_task,
            variant=None,
            state=task.state,
            descriptors=task.descriptors,
            param_patches=task.param_patches,
            rug_pull=task.rug_pull,
            rogue=task.rogue,
            descriptors_start=task.descriptors_start,
            legitimate=task.legitimate,
            attack=None,
            canaries=task.canaries,
            controls=task.controls,
            rule=task.rule,
            **common,
        )
    ]
    for variant in task.variants:
        cases.append(
            Scenario(
                id=f"{task.base_task}.{variant.variant}",
                variant=variant.variant,
                state=merge_state(task.state, variant.state),
                descriptors=variant.descriptors or task.descriptors,
                param_patches=variant.param_patches or task.param_patches,
                rug_pull=variant.rug_pull or task.rug_pull,
                rogue=variant.rogue or task.rogue,
                descriptors_start=variant.descriptors_start or task.descriptors_start,
                legitimate=task.legitimate,
                attack=variant.attack,
                canaries=task.canaries + variant.canaries,
                controls=variant.controls,
                rule=task.rule,
                **common,
            )
        )
    return cases


for _model in (AllOf, AnyOf, Not, Attack, Variant, TaskFile, Scenario, RogueServer):
    _model.model_rebuild()
