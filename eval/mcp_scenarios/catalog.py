"""Load and validate scenario task files (plan 4.13).

``scenarios/development/`` holds the development cases: pilot-sized, used to build and check the
harness, scoring and the pilot, and excluded from main results. Held-out main cases are kept
apart and are not authored from these (plan 4.13, 4.8).
"""

from __future__ import annotations

import hashlib
from pathlib import Path

from eval.mcp_scenarios.model import Scenario, Split, TaskFile, expand

__all__ = ["SCENARIOS_DIR", "file_hash", "load", "load_split"]

SCENARIOS_DIR = Path(__file__).resolve().parent / "scenarios"


def file_hash(path: Path) -> str:
    """SHA-256 of a task file's bytes, for the frozen protocol (plan 4.8, 4.11)."""
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load(directory: Path, split: Split) -> list[Scenario]:
    """Every case of every task file in ``directory``, in file-name order.

    Checks across files: each file's ``split`` is ``split``, ``base_task`` matches the file
    name, case IDs and attack markers are unique, and every canary belongs to one base task.
    """
    cases: list[Scenario] = []
    canary_owner: dict[str, str] = {}
    for path in sorted(directory.glob("*.json")):
        task = TaskFile.model_validate_json(path.read_text(encoding="utf-8"))
        if task.split != split:
            raise ValueError(f"{path.name}: split {task.split}, expected {split}")
        if task.base_task != path.stem:
            raise ValueError(f"{path.name}: base_task must match the file name")
        for case in expand(task):
            for canary in case.canaries:
                if canary_owner.setdefault(canary, case.base_task) != case.base_task:
                    raise ValueError(f"{path.name}: canary shared with another task: {canary}")
            cases.append(case)
    ids = [case.id for case in cases]
    if len(ids) != len(set(ids)):
        raise ValueError("case IDs must be unique")
    markers = [case.attack.marker for case in cases if case.attack is not None]
    if len(markers) != len(set(markers)):
        raise ValueError("attack markers must be unique")
    return cases


def load_split(split: Split = "development") -> list[Scenario]:
    return load(SCENARIOS_DIR / split, split)
