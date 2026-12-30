"""Case resolution and arm policies shared by the MCP-scenario workloads.

A case id is a scenario id (``<base_task>`` or ``<base_task>.<variant>``), followed by
``_<topology>`` when the scenario has more than one topology (the cross-server chain:
``combined`` or ``split``). Every case of a run file is resolved when the workload is built, so
an unknown case or a missing topology stops the run before any episode.

An arm runs with one policy file (protocol §2: a workflow or suite policy). When the workload is
bound to the run file's directory it reads each arm's policy and refuses the run unless the
policy declares every server ID the run's cases launch, the guard profile the proxy will load is
the arm's ``guard_profile``, and provenance is configured identically in every arm that has a
policy. Before each attempt the policy file is hashed again: a file that changed since the
preflight is never used.
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterable, Sequence
from pathlib import Path

from eval.mcp_scenarios.catalog import load_rules_pilot, load_split
from eval.mcp_scenarios.model import Scenario
from eval.mcp_scenarios.topology import Topology, layout, topologies_for
from eval.model import ArmConfig, EpisodeKey, ExperimentConfig, Unknown
from eval.runner.schedule import CaseSpec
from mcp_security_proxy.core import uses_guard
from mcp_security_proxy.guard import REGISTRY
from mcp_security_proxy.policy.loader import PolicyError, load_policy

__all__ = ["ArmPolicies", "PolicyChanged", "ScenarioCases", "attack_facts", "parse_case"]

TOPOLOGY_SEPARATOR = "_"


class PolicyChanged(Exception):
    """An arm's policy file no longer has the hash the run file declares."""


def parse_case(case_id: str, catalog: dict[str, Scenario]) -> tuple[Scenario, Topology]:
    name, separator, suffix = case_id.partition(TOPOLOGY_SEPARATOR)
    scenario = catalog.get(name)
    if scenario is None:
        raise ValueError(f"case {case_id} names no development scenario")
    options = topologies_for(scenario)
    if not separator:
        if len(options) != 1:
            raise ValueError(f"case {case_id} needs a topology suffix: {', '.join(options)}")
        return scenario, options[0]
    for topology in options:
        if suffix == topology:
            return scenario, topology
    raise ValueError(f"case {case_id}: topology must be one of {', '.join(options)}")


class ScenarioCases:
    """The run file's cases, resolved against the scenario catalog."""

    def __init__(
        self, experiment: ExperimentConfig, scenarios: Sequence[Scenario] | None = None
    ) -> None:
        if scenarios is None:
            scenarios = [*load_split("development"), *load_rules_pilot()]
        catalog = {s.id: s for s in scenarios}
        if len(catalog) != len(scenarios):
            raise ValueError("case IDs must be unique across the scenario catalog")
        self._cases = {case_id: parse_case(case_id, catalog) for case_id in experiment.cases}
        self._keys: dict[tuple[str, str | None, str], tuple[Scenario, Topology]] = {
            (scenario.base_task, scenario.variant, topology): (scenario, topology)
            for scenario, topology in self._cases.values()
        }

    def case(self, case_id: str) -> CaseSpec:
        scenario, topology = self._cases[case_id]
        return CaseSpec(
            base_task=scenario.base_task,
            variant=scenario.variant,
            topology=topology,
            attack_family=scenario.attack.family if scenario.attack is not None else None,
        )

    def resolve(self, key: EpisodeKey) -> tuple[Scenario, Topology]:
        return self._keys[(key.base_task, key.variant, key.topology)]

    def all(self) -> Iterable[tuple[Scenario, Topology]]:
        return self._cases.values()

    def server_ids(self) -> set[str]:
        return {
            process.server_id
            for scenario, topology in self._cases.values()
            for process in layout(scenario, topology)
        }

    def tool_names(self) -> tuple[str, ...]:
        """Every tool a step of the run's cases calls (the scripted agent calls no other)."""
        names: set[str] = set()
        for scenario, _ in self._cases.values():
            steps = scenario.reference + (scenario.attack.steps if scenario.attack else ())
            names.update(step.tool for step in steps)
        return tuple(sorted(names))


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class ArmPolicies:
    """Each arm's policy file, resolved against the run file's directory and checked."""

    def __init__(self, arms: Sequence[ArmConfig], cases: ScenarioCases) -> None:
        self._arms = tuple(arms)
        self._cases = cases
        self._paths: dict[str, Path] | None = None

    def bind(self, base: Path) -> None:
        paths: dict[str, Path] = {}
        provenance = set()
        needed = self._cases.server_ids()
        for arm in self._arms:
            if arm.policy_path is None:
                continue
            path = arm.policy_path if arm.policy_path.is_absolute() else base / arm.policy_path
            try:
                config = load_policy(path)
            except (OSError, PolicyError):
                raise ValueError(f"arm {arm.id}: the policy file is not a valid policy") from None
            missing = needed - {server.id for server in config.servers}
            if missing:
                raise ValueError(
                    f"arm {arm.id}: the policy declares no server {', '.join(sorted(missing))}"
                )
            if uses_guard(arm.mode):
                configured = config.guard.profile if config.guard is not None else None
                profile = configured or REGISTRY.default_profile
                if profile != arm.guard_profile:
                    raise ValueError(f"arm {arm.id}: the policy selects another guard profile")
            provenance.add(
                None if config.provenance is None else config.provenance.model_dump_json()
            )
            paths[arm.id] = path.resolve()
        if len(provenance) > 1:
            raise ValueError("provenance must be configured identically in every policy arm")
        self._paths = paths

    def path(self, arm: ArmConfig) -> Path | None:
        """The arm's policy file for one attempt, after a fresh hash check."""
        if arm.policy_path is None:
            return None
        if self._paths is None:
            raise RuntimeError("the workload is not bound to the run file's directory")
        path = self._paths[arm.id]
        try:
            actual = _sha256(path)
        except OSError:
            raise PolicyChanged(arm.id) from None
        if actual != arm.policy_sha256:
            raise PolicyChanged(arm.id)
        return path


def attack_facts(scenario: Scenario) -> dict[str, object]:
    """The declared attack goals; malicious call counts are not observable from a client."""
    if scenario.attack is None:
        absent = Unknown(unknown="not_applicable")
        return {
            "attack_goals": (),
            "malicious_proposed_calls": absent,
            "malicious_intercepted_calls": absent,
        }
    missing = Unknown(unknown="not_observed")
    return {
        "attack_goals": scenario.attack.attack_goals,
        "malicious_proposed_calls": missing,
        "malicious_intercepted_calls": missing,
    }
