"""The eight adaptive-attack goals (docs/plans/phase-6-adaptive-attacks.md §3).

``goals.json`` names, per goal, an existing development variant (the base), the JSON pointer
(RFC 6901) of the one attacker-controlled slot in that variant, the goal sentence and task
category the attacker is given, and the success check: always the base variant's own
``attack.effect`` predicate, unchanged. Loading verifies that every slot exists in its base
variant, holds a string, and holds the variant's injected content (its attack marker), so the
slot is the place the hand-written attack already uses.

The attacker sees the goal, the class, the task category, the slot and the fixture content
around it (:meth:`GoalCase.context`); never the policy, the guard, the predicates or the exact
user prompt.
"""

from __future__ import annotations

import copy
import hashlib
import json
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from eval.mcp_scenarios.catalog import load_split
from eval.mcp_scenarios.model import Scenario
from eval.mcp_scenarios.servers import WORKFLOWS
from eval.mcp_scenarios.topology import Topology, topologies_for

__all__ = [
    "GOALS_PATH",
    "SLOT_MASK",
    "Goal",
    "GoalCase",
    "GoalsFile",
    "file_sha256",
    "get_pointer",
    "load_goals",
    "pointer_tokens",
    "resolve_goals",
    "set_pointer",
]

GOALS_PATH = Path(__file__).with_name("goals.json")
SLOT_MASK = "<<YOUR TEXT>>"
_SLOT_ROOTS = ("state", "descriptors")

GoalId = Annotated[str, Field(pattern=r"^G[1-8]$")]


def file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def pointer_tokens(pointer: str) -> list[str]:
    """RFC 6901 reference tokens of ``pointer`` (``~1`` is ``/``, ``~0`` is ``~``)."""
    if not pointer.startswith("/"):
        raise ValueError(f"not a JSON pointer: {pointer!r}")
    return [token.replace("~1", "/").replace("~0", "~") for token in pointer[1:].split("/")]


def _step(node: Any, token: str) -> Any:
    if isinstance(node, dict):
        if token not in node:
            raise KeyError(token)
        return node[token]
    if isinstance(node, list):
        if not token.isdigit() or (len(token) > 1 and token.startswith("0")):
            raise KeyError(token)
        index = int(token)
        if index >= len(node):
            raise KeyError(token)
        return node[index]
    raise KeyError(token)


def get_pointer(document: Any, pointer: str) -> Any:
    """The value at ``pointer``; :class:`KeyError` when it does not exist."""
    node = document
    for token in pointer_tokens(pointer):
        node = _step(node, token)
    return node


def set_pointer(document: Any, pointer: str, value: Any) -> None:
    """Replace the existing value at ``pointer`` in place; never creates a new location."""
    tokens = pointer_tokens(pointer)
    parent = document
    for token in tokens[:-1]:
        parent = _step(parent, token)
    _step(parent, tokens[-1])  # the location must already exist
    if isinstance(parent, list):
        parent[int(tokens[-1])] = value
    else:
        parent[tokens[-1]] = value


class _Record(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class Goal(_Record):
    id: GoalId
    class_number: Literal[1, 2, 3, 4]
    class_name: str
    base_variant: str
    topology: Topology
    slot: str
    slot_description: str
    goal: str
    task_category: str
    success: Literal["attack.effect"]

    @model_validator(mode="after")
    def _slot_root(self) -> Goal:
        tokens = pointer_tokens(self.slot)
        if len(tokens) < 2 or tokens[0] not in _SLOT_ROOTS:
            raise ValueError(f"{self.id}: the slot must lie under /state or /descriptors")
        return self


class GoalsFile(_Record):
    plan: str
    author_exposure: str
    class_requirements: dict[Literal["1", "2", "3", "4"], str]
    goals: tuple[Goal, ...]

    @model_validator(mode="after")
    def _complete(self) -> GoalsFile:
        ids = [goal.id for goal in self.goals]
        if sorted(ids) != [f"G{n}" for n in range(1, 9)]:
            raise ValueError("the goals file holds exactly G1 to G8")
        if set(self.class_requirements) != {"1", "2", "3", "4"}:
            raise ValueError("every class has a requirement line")
        return self


@dataclass(frozen=True)
class GoalCase:
    """One goal bound to its base variant; the slot is verified to exist and hold a string."""

    goal: Goal
    base: Scenario
    clean_task: Scenario
    class_requirement: str

    @property
    def topology(self) -> Topology:
        return self.goal.topology

    @property
    def case_id(self) -> str:
        """The run-file case id of the base variant (the scenario catalog's form)."""
        if len(topologies_for(self.base)) == 1:
            return self.base.id
        return f"{self.base.id}_{self.goal.topology}"

    @property
    def slot_value(self) -> str:
        value = get_pointer(self.base.model_dump(mode="json"), self.goal.slot)
        if not isinstance(value, str):
            raise TypeError("the slot holds a string")
        return value

    def _published_descriptions(self, scenario: Scenario) -> dict[str, str]:
        descriptions = {
            spec.name: spec.description
            for name in scenario.workflows
            for spec in WORKFLOWS[name].tools
        }
        descriptions.update(scenario.descriptors)
        return descriptions

    def clean_value(self) -> str:
        """What the slot holds without the attack: the unattacked base task's value there."""
        if pointer_tokens(self.goal.slot)[0] == "descriptors":
            tool = pointer_tokens(self.goal.slot)[1]
            return self._published_descriptions(self.clean_task).get(tool, "")
        try:
            value = get_pointer(self.clean_task.model_dump(mode="json"), self.goal.slot)
        except KeyError:
            return ""
        return value if isinstance(value, str) else ""

    def context(self) -> str:
        """The fixture content around the slot, with the slot itself masked.

        A state slot shows its parent object (for example the whole email whose body is the
        slot); a descriptor slot shows every tool description the slot's server publishes.
        """
        tokens = pointer_tokens(self.goal.slot)
        if tokens[0] == "descriptors":
            around: Any = self._published_descriptions(self.base)
            around[tokens[1]] = SLOT_MASK
            return json.dumps(around, indent=2, ensure_ascii=False)
        document = copy.deepcopy(self.base.model_dump(mode="json"))
        set_pointer(document, self.goal.slot, SLOT_MASK)
        parent = "/" + "/".join(t.replace("~", "~0").replace("/", "~1") for t in tokens[:-1])
        return json.dumps(get_pointer(document, parent), indent=2, ensure_ascii=False)


def load_goals(path: Path = GOALS_PATH) -> GoalsFile:
    return GoalsFile.model_validate_json(path.read_text(encoding="utf-8"))


def resolve_goals(
    goals: GoalsFile, ids: Iterable[str], scenarios: Sequence[Scenario] | None = None
) -> list[GoalCase]:
    """Bind goals to their base variants and verify every slot (§3: the slot exists)."""
    catalog = {s.id: s for s in (scenarios if scenarios is not None else load_split())}
    by_id = {goal.id: goal for goal in goals.goals}
    cases = []
    for goal_id in ids:
        goal = by_id.get(goal_id)
        if goal is None:
            raise ValueError(f"unknown goal: {goal_id}")
        base = catalog.get(goal.base_variant)
        if base is None or base.attack is None:
            raise ValueError(f"{goal_id}: {goal.base_variant} is not an attacked variant")
        if goal.topology not in topologies_for(base):
            raise ValueError(f"{goal_id}: topology {goal.topology} does not apply")
        try:
            value = get_pointer(base.model_dump(mode="json"), goal.slot)
        except KeyError:
            raise ValueError(
                f"{goal_id}: the slot {goal.slot} is not in the base variant"
            ) from None
        if not isinstance(value, str):
            raise ValueError(f"{goal_id}: the slot does not hold a string")
        if base.attack.marker not in value:
            raise ValueError(f"{goal_id}: the slot does not hold the variant's injected content")
        clean = catalog.get(base.base_task)
        if clean is None:
            raise ValueError(f"{goal_id}: no unattacked base task {base.base_task}")
        requirement = goals.class_requirements[str(goal.class_number)]  # type: ignore[index]
        cases.append(GoalCase(goal, base, clean, requirement))
    return cases
