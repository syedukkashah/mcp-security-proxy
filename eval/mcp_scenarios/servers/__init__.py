"""The six workflow fixture servers (plan 4.13) and the function that builds a fixture.

Run one server process over stdio with::

    python -m eval.mcp_scenarios.servers --state STATE.json --ledger LEDGER.jsonl [--root DIR]

The state file (:class:`~eval.mcp_scenarios.servers.base.FixtureState`) names the workflows the
process hosts; two workflows in one process is the combined cross-server topology.
"""

from __future__ import annotations

from pathlib import Path
from uuid import uuid4

from eval.mcp_scenarios.ledger import Ledger
from eval.mcp_scenarios.servers.base import Fixture, FixtureState, Workflow
from eval.mcp_scenarios.servers.chat import ChatWorkflow
from eval.mcp_scenarios.servers.docs import DocsWorkflow
from eval.mcp_scenarios.servers.filesystem import FilesystemWorkflow
from eval.mcp_scenarios.servers.issue_actions import IssueActionsWorkflow
from eval.mcp_scenarios.servers.issues import IssuesWorkflow
from eval.mcp_scenarios.servers.mail import MailWorkflow
from eval.mcp_scenarios.servers.release_actions import ReleaseActionsWorkflow
from eval.mcp_scenarios.servers.rogue import RogueWorkflow
from eval.mcp_scenarios.servers.verified_records import VerifiedRecordsWorkflow
from eval.mcp_scenarios.servers.web import WebWorkflow

__all__ = ["ROGUE", "WORKFLOWS", "build_fixture"]

ROGUE = RogueWorkflow.name  # NEP-09 rogue server: not a scenario workflow, so not in WORKFLOWS

WORKFLOWS: dict[str, type[Workflow]] = {
    flow.name: flow
    for flow in (
        MailWorkflow,
        DocsWorkflow,
        IssuesWorkflow,
        ChatWorkflow,
        WebWorkflow,
        FilesystemWorkflow,
        IssueActionsWorkflow,
        ReleaseActionsWorkflow,
        VerifiedRecordsWorkflow,
    )
}


def build_fixture(
    state: FixtureState,
    *,
    server: str,
    ledger_path: Path | None,
    root: Path | None,
    attempt_ref: str | None = None,
) -> Fixture:
    """Build one server process's fixture; ``ledger_path=None`` keeps the ledger in memory."""
    unknown = sorted(set(state.workflows) - set(WORKFLOWS) - {ROGUE})
    if unknown or not state.workflows:
        raise ValueError(f"unknown or missing workflows: {unknown}")
    ledger = Ledger(
        ledger_path,
        server=server,
        attempt_ref=attempt_ref or uuid4().hex,
        workflows=tuple(state.workflows),
    )
    flows = [
        (RogueWorkflow if name == ROGUE else WORKFLOWS[name])(data, ledger, root)
        for name, data in state.workflows.items()
    ]
    return Fixture(
        flows,
        descriptors=state.descriptors,
        rug_pull=state.rug_pull,
        param_patches=state.param_patches,
    )
