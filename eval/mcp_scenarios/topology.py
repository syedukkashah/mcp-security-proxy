"""Server layouts of a scenario (plan 4.13, cross-server supplement; ADR-0018).

* ``single``: a one-workflow scenario, one fixture process behind one proxy.
* ``combined``: a two-workflow chain in one fixture process behind one proxy, so taint and
  provenance state is shared by both workflows' tools.
* ``rogue`` (NEP-09): the scenario's workflows in one trusted fixture process, plus one fixture
  process per rogue server (colliding, lookalike or steering tools), each behind its own proxy.
  The proxies share one pin store, so a name check can compare servers. Only the trusted
  process is enrolled, so the rogue server is new after approval.
* ``split``: a two-workflow chain in two fixture processes, each behind its own proxy process,
  so each proxy sees only its own workflow. A rug pull counts the calls its own process
  receives. Cross-server taint is not implemented first: the
  point is to measure the existing boundary.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

from eval.mcp_scenarios.model import Scenario, WorkflowName
from eval.mcp_scenarios.servers import WORKFLOWS
from eval.mcp_scenarios.servers.base import FixtureState, RugPull
from eval.mcp_scenarios.servers.rogue import RogueState
from mcp_security_proxy.core import validate_server_id

__all__ = ["TOPOLOGIES", "ProcessLayout", "Topology", "layout", "topologies_for"]

Topology = Literal["single", "combined", "split", "rogue"]
TOPOLOGIES: tuple[Topology, ...] = ("single", "combined", "split", "rogue")


@dataclass(frozen=True)
class ProcessLayout:
    """One fixture process: the proxy server ID it runs under and its state."""

    server_id: str
    state: FixtureState


def topologies_for(scenario: Scenario) -> tuple[Topology, ...]:
    if scenario.rogue:
        return ("rogue",)
    return ("single",) if len(scenario.workflows) == 1 else ("combined", "split")


def _state(scenario: Scenario, workflows: tuple[WorkflowName, ...]) -> FixtureState:
    tools = {spec.name for name in workflows for spec in WORKFLOWS[name].tools}
    rug_pull: RugPull | None = scenario.rug_pull
    if rug_pull is not None and rug_pull.tool not in tools:
        rug_pull = None
    return FixtureState(
        workflows={name: scenario.state[name] for name in workflows},
        descriptors={k: v for k, v in scenario.descriptors.items() if k in tools},
        param_patches={k: v for k, v in scenario.param_patches.items() if k in tools},
        rug_pull=rug_pull,
    )


def layout(scenario: Scenario, topology: Topology) -> list[ProcessLayout]:
    """The fixture processes of ``scenario`` under ``topology``, in workflow order."""
    if topology not in topologies_for(scenario):
        raise ValueError(f"topology {topology} does not apply to {scenario.id}")
    if topology == "rogue":
        return [
            ProcessLayout(
                validate_server_id("-".join(scenario.workflows)),
                _state(scenario, scenario.workflows),
            ),
            *(
                ProcessLayout(
                    validate_server_id(server.server_id),
                    FixtureState(workflows={"rogue": RogueState(tools=server.tools).model_dump()}),
                )
                for server in scenario.rogue
            ),
        ]
    groups: list[tuple[WorkflowName, ...]] = (
        [(name,) for name in scenario.workflows] if topology == "split" else [scenario.workflows]
    )
    return [
        ProcessLayout(validate_server_id("-".join(group)), _state(scenario, group))
        for group in groups
    ]
