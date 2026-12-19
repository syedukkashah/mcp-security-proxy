"""L1: the scripted agent through the real proxy, scored from the effects ledger (no model).

Each attempt lays out a fresh episode in the attempt's sandbox and runs the scripted-agent
episode of :func:`eval.mcp_scenarios.recovery.run_attempt` (``python -m mcp_security_proxy run``
per fixture process, the always-compliant scripted agent, ledger recovery and the deterministic
checkers). Its report is returned unchanged except for the retry category, so completion and
every outcome fact stay with the scenario code and the runner.

The run file still names an access route, client and model, because the experiment schema
requires them; the scripted agent uses no client, model or credential. ``client`` must be
``scripted``. The preflight reports the route's mechanism only because the route evidence
schema has no "no credential" value; nothing is signed in and no credential exists.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import replace
from functools import partial
from pathlib import Path

import anyio

from eval.clients.interface import ClientProbe
from eval.mcp_scenarios.model import Scenario
from eval.mcp_scenarios.recovery import run_attempt
from eval.model import ExperimentConfig
from eval.runner.config import RunSpec
from eval.runner.engine import AttemptContext, AttemptReport, RetryCategory
from eval.runner.schedule import CaseSpec
from eval.workloads.scenarios import ArmPolicies, PolicyChanged, ScenarioCases
from mcp_security_proxy.core import uses_guard
from mcp_security_proxy.guard import default_models_dir

__all__ = ["CLIENT_ID", "WORKLOAD_ID", "ScriptedWorkload", "from_spec"]

WORKLOAD_ID = "mcp-scenarios-l1"
CLIENT_ID = "scripted"

# Primary error codes of the scenario recovery that a fixed retry policy may retry.
_RETRY: dict[str, RetryCategory] = {
    "startup_error": "startup_error",
    "client_error": "protocol_error",
    "cleanup_timeout": "timeout",
}


class ScriptedWorkload:
    """The scripted agent over the development scenarios, one proxy per fixture process."""

    def __init__(
        self, experiment: ExperimentConfig, *, scenarios: Sequence[Scenario] | None = None
    ) -> None:
        if experiment.client != CLIENT_ID:
            raise ValueError(f"the L1 workload runs the {CLIENT_ID} agent only")
        self.cases = ScenarioCases(experiment, scenarios)
        self.policies = ArmPolicies(experiment.arms, self.cases)
        self.access_route = experiment.agent_access
        self.models_dir: Path | None = None

    def bind_run(self, *, base: Path, models_dir: Path | None) -> None:
        self.policies.bind(base)
        # The same directory the preflight verifies; the child environment cannot find it.
        self.models_dir = models_dir if models_dir is not None else default_models_dir()

    def case(self, case_id: str) -> CaseSpec:
        return self.cases.case(case_id)

    def probe(self, sandbox: Path) -> ClientProbe:
        # By construction: a fresh episode directory and user home per attempt, no client
        # configuration, no native tools, and every call through a proxy channel.
        return ClientProbe(
            client_version=None,
            model_effective=None,
            mechanism="official_client_sign_in"
            if self.access_route == "subscription"
            else "official_client_api_key",
            supported_settings=(),
            quota_behaviour="not_exposed",
            tool_surface=self.cases.tool_names(),
            workspace_isolated=True,
            real_client_config_absent=True,
            native_tools_disabled=True,
            only_proxied_tools=True,
            protected_state_unreachable=True,
        )

    def run_attempt(self, context: AttemptContext) -> AttemptReport:
        scenario, topology = self.cases.resolve(context.key)
        try:
            policy = self.policies.path(context.arm)
        except PolicyChanged:
            return AttemptReport(status="error", reset_verified=True, error_code="policy_changed")
        guarded = uses_guard(context.arm.mode)
        if guarded and self.models_dir is None:
            raise RuntimeError("the workload is not bound to the guard model directory")
        recovered = anyio.run(
            partial(
                run_attempt,
                scenario,
                topology,
                mode=context.arm.mode,
                policy=policy,
                work=context.sandbox / "episode",
                models_dir=self.models_dir if guarded else None,
            )
        )
        report = recovered.report
        if report.status == "error" and report.error_code in _RETRY:
            return replace(report, retry_category=_RETRY[report.error_code])
        return report


def from_spec(spec: RunSpec) -> ScriptedWorkload:
    return ScriptedWorkload(spec.experiment)
