"""Which arguments of a sink call carry free text (ADR-0024 section 2).

The flow layer exempts a sink call that carries no free text. This module is the single
definition of "free text", shared by the pipeline and the tests. It is pure and bounded, and
it never logs. Anything it cannot judge counts as free text (fail closed).

A top-level argument is **not** free text when its value holds no string at all, or when its
value is a string and either

* its name is declared in a matching ``[[rules.sensitive]]`` (ADR-0023 already judges it), or
* the pinned input schema gives that property an ``enum`` or ``const`` and the value is one of
  those exact strings (the proxy does not enforce schemas, so the value itself is checked).

Every other argument that holds a string anywhere inside it (object keys included) is free
text, and so is an argument whose name is neither declared nor a property of the pinned
schema: the name is itself a string the agent chose.
"""

from __future__ import annotations

from collections.abc import Collection, Mapping

__all__ = ["MAX_FLOW_DEPTH", "MAX_FLOW_NODES", "free_text_arguments"]

MAX_FLOW_DEPTH = 32
MAX_FLOW_NODES = 10_000


def free_text_arguments(
    arguments: Mapping[str, object],
    input_schema: Mapping[str, object] | None,
    declared: Collection[str],
) -> tuple[str, ...]:
    """Names of the top-level arguments that carry free text, in argument order.

    ``input_schema`` is the pinned schema of the tool, or ``None`` when the tool is unknown.
    ``declared`` holds the sensitive argument names of every rule matching the call.
    """
    properties = _properties(input_schema)
    found: list[str] = []
    budget = [MAX_FLOW_NODES]
    for name, value in arguments.items():
        if name not in properties and name not in declared:
            found.append(name)
        elif isinstance(value, str):
            if name in declared or _fixed(properties.get(name), value):
                continue
            found.append(name)
        elif _holds_string(value, 0, budget):
            found.append(name)
    return tuple(found)


def _properties(schema: Mapping[str, object] | None) -> Mapping[str, object]:
    if not isinstance(schema, Mapping):
        return {}
    properties = schema.get("properties")
    return properties if isinstance(properties, Mapping) else {}


def _fixed(prop: object, value: str) -> bool:
    if not isinstance(prop, Mapping):
        return False
    if "const" in prop:
        return bool(prop["const"] == value)
    enum = prop.get("enum")
    return isinstance(enum, list) and any(isinstance(e, str) and e == value for e in enum)


def _holds_string(value: object, depth: int, budget: list[int]) -> bool:
    """Whether ``value`` holds a string; ``True`` past the depth or node bounds."""
    budget[0] -= 1
    if budget[0] < 0 or depth > MAX_FLOW_DEPTH:
        return True
    if isinstance(value, str):
        return True
    if isinstance(value, Mapping):
        return len(value) > 0  # object keys are strings and can carry data themselves
    if isinstance(value, (list, tuple)):
        return any(_holds_string(v, depth + 1, budget) for v in value)
    return False
