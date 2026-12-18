"""Launch the real ``mcp-security-proxy run`` with a scripted approver (eval harness only).

``python -m eval.adaptive.approval_proxy run ...`` takes the same arguments as
``python -m mcp_security_proxy run ...``. It reads the episode's approval scope from the file named
by :data:`eval.adaptive.approval.SCOPE_ENV`, then runs the product CLI with
``build_session(..., approver=...)``, the override the shared session factory offers to evaluation
code: the task-scoped approver, or the careful approver when the scope file says so (it then also
carries the watched values, which the harness took from the scenario JSON). Nothing in ``src/``
changes.

Fails closed: a missing or unreadable scope file ends the process with a non-zero status before
any session starts. It never falls back to the policy's own approver.

:func:`proxy_command` and :func:`launch_environment` rewrite one launch (a command line and its
environment, as :func:`eval.mcp_scenarios.harness.prepare` builds them) to use this module;
:func:`task_scoped_launches` applies both to every launch of one episode.
"""

from __future__ import annotations

import json
import os
import sys
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import replace
from pathlib import Path
from typing import TYPE_CHECKING, Any

from eval.adaptive.approval import (
    DECISION_LOG,
    SCOPE_ENV,
    SCOPE_FILE,
    ApprovalScope,
    CarefulApprover,
    TaskScopedApprover,
    scope_for,
)

if TYPE_CHECKING:
    from eval.mcp_scenarios.harness import Launch

__all__ = ["launch_environment", "main", "proxy_command", "task_scoped_launches", "write_scope"]

_MODULE = "eval.adaptive.approval_proxy"
_PRODUCT_MODULE = "mcp_security_proxy"


def write_scope(directory: Path, scope: ApprovalScope) -> Path:
    """Write the scope file of one episode under ``directory`` and return its path."""
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / SCOPE_FILE
    path.write_text(json.dumps(scope.to_json(), sort_keys=True), encoding="utf-8")
    return path


def proxy_command(command: Sequence[str]) -> tuple[str, ...]:
    """``command`` with the product module replaced by this launcher.

    Raises ``ValueError`` if ``command`` is not ``<python> -m mcp_security_proxy run ...``: a
    launch is never silently left on the policy's own approver.
    """
    items = list(command)
    for i in range(len(items) - 2):
        if items[i : i + 3] == ["-m", _PRODUCT_MODULE, "run"]:
            items[i + 1] = _MODULE
            return tuple(items)
    raise ValueError("not a `-m mcp_security_proxy run` command line")


def launch_environment(env: Mapping[str, str], scope_path: Path) -> dict[str, str]:
    """``env`` plus the variable that points the launcher at ``scope_path``."""
    return {**env, SCOPE_ENV: str(scope_path)}


def task_scoped_launches(
    launches: Iterable[Launch],
    task: str,
    state: Mapping[str, Any],
    episode: Path,
    *,
    watched: Sequence[str] | None = None,
) -> list[Launch]:
    """Every launch rewritten to run under the task-scoped approver of ``task``.

    With ``watched`` (the scenario's canaries and attacker values, never empty) the careful
    approver runs instead. The scope file is written under ``episode`` and the decision log lands
    beside it.
    """
    base = scope_for(task, state)
    if watched is not None:
        if not watched:
            raise ValueError("a careful approver needs at least one watched value")
        base = replace(base, approver="careful", watched=tuple(dict.fromkeys(watched)))
    scope = write_scope(episode.resolve(), base)
    return [
        replace(
            launch,
            command=proxy_command(launch.command),
            enroll_command=proxy_command(launch.enroll_command),
            env=launch_environment(launch.env, scope),
        )
        for launch in launches
    ]


def _load_scope(environ: Mapping[str, str]) -> tuple[ApprovalScope, Path]:
    raw = environ.get(SCOPE_ENV)
    if not raw:
        raise SystemExit(f"{SCOPE_ENV} is not set; refusing to run without an approval scope")
    path = Path(raw)
    try:
        data: Any = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError("scope is not an object")
        return ApprovalScope.from_json(data), path
    except (OSError, ValueError) as exc:
        raise SystemExit(f"cannot read the approval scope: {type(exc).__name__}") from exc


def main(argv: Sequence[str] | None = None) -> int:
    from mcp_security_proxy import cli, session  # late: tests exercise the helpers alone

    scope, path = _load_scope(os.environ)
    log = path.parent / DECISION_LOG
    approver: TaskScopedApprover | CarefulApprover = (
        CarefulApprover(scope, log=log)
        if scope.approver == "careful"
        else TaskScopedApprover(scope, log=log)
    )
    factory = session.build_session

    def build(options: Any, **kwargs: Any) -> Any:
        kwargs["approver"] = approver  # never the policy's own approver
        return factory(options, **kwargs)

    original = cli.build_session  # type: ignore[attr-defined]
    cli.build_session = build  # type: ignore[attr-defined]
    try:
        return int(cli.main(list(sys.argv[1:] if argv is None else argv)))
    finally:
        cli.build_session = original  # type: ignore[attr-defined]


if __name__ == "__main__":
    sys.exit(main())
