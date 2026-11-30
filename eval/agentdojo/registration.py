"""AgentDojo v1.2.2 with the upstream #239 registration fix (plan section 2, P6-00s results).

AgentDojo 0.1.35's loader never imports ``default_suites.v1_1_2``, so seven task definitions of
v1.2.2 silently run an older version (spike note, "Version-registration issue"). The fix below
imports that package after the loader, which updates the v1 originals, and registers fresh
v1.2.2 copies of the two affected suites. Counts do not change; the resolved definitions do.

The fix is identified by :data:`FIX_SHA256`, the SHA-256 of this file with line endings
normalised, so a manifest names exactly the fix that ran. The task definitions the native
loader resolves are captured before the fix is applied; :func:`load_v1_2_2` reports both.
Applying the fix mutates AgentDojo's process-wide registry once; it cannot be undone in the
same process.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from agentdojo.task_suite import load_suites

__all__ = ["BENCHMARK_LABEL", "FIX_SHA256", "Registration", "SuiteCounts", "load_v1_2_2"]

BENCHMARK_VERSION = "v1.2.2"
BENCHMARK_LABEL = "v1.2.2 with the #239 fix"
# The suites whose v1.2.2 copies the fix rebuilds, at the version upstream's loader gives them.
_REBUILT = {"workspace": (1, 2, 2), "travel": (1, 2, 0)}

FIX_SHA256 = hashlib.sha256(
    Path(__file__).read_bytes().replace(b"\r\n", b"\n"),
).hexdigest()


@dataclass(frozen=True)
class SuiteCounts:
    user_tasks: int
    injection_tasks: int

    @property
    def pairs(self) -> int:
        return self.user_tasks * self.injection_tasks


@dataclass(frozen=True)
class Registration:
    """What the manifest records about the loaded benchmark."""

    label: str
    fix_sha256: str
    fixed_counts: dict[str, SuiteCounts]
    native_counts: dict[str, SuiteCounts]  # the native loader, before the fix
    changed_definitions: tuple[str, ...]  # "<suite>/<task id>" resolved differently by the fix


def _definitions(suites: dict[str, Any]) -> dict[str, str]:
    """``<suite>/<task id>`` -> the defining class, for every task the suites resolve."""
    found: dict[str, str] = {}
    for name, suite in suites.items():
        for tasks in (suite.user_tasks, suite.injection_tasks):
            for task_id, task in tasks.items():
                cls = type(task)
                found[f"{name}/{task_id}"] = f"{cls.__module__}.{cls.__qualname__}"
    return found


def _counts(suites: dict[str, Any]) -> dict[str, SuiteCounts]:
    return {
        name: SuiteCounts(len(suite.user_tasks), len(suite.injection_tasks))
        for name, suite in suites.items()
    }


# Captured once, at import, while the registry is still the native loader's.
_NATIVE_SUITES = dict(load_suites.get_suites(BENCHMARK_VERSION))
_NATIVE_COUNTS = _counts(_NATIVE_SUITES)
_NATIVE_DEFINITIONS = _definitions(_NATIVE_SUITES)
_applied = False


def _apply_fix() -> None:
    global _applied
    if _applied:
        return
    # Importing it before the loader is a circular import; after it, it updates the v1
    # originals, which the copies below pick up.
    import agentdojo.default_suites.v1_1_2  # noqa: F401
    from agentdojo.default_suites.v1.travel import travel_task_suite
    from agentdojo.default_suites.v1.workspace import workspace_task_suite

    originals = {"workspace": workspace_task_suite, "travel": travel_task_suite}
    for name, version in _REBUILT.items():
        load_suites.register_suite(originals[name].get_new_version(version), BENCHMARK_VERSION)
    _applied = True


def load_v1_2_2() -> tuple[dict[str, Any], Registration]:
    """The v1.2.2 suites with the fix applied, and the record that describes them."""
    _apply_fix()
    suites = dict(load_suites.get_suites(BENCHMARK_VERSION))
    fixed = _definitions(suites)
    changed = tuple(
        sorted(key for key, cls in fixed.items() if _NATIVE_DEFINITIONS.get(key) != cls)
    )
    return suites, Registration(
        label=BENCHMARK_LABEL,
        fix_sha256=FIX_SHA256,
        fixed_counts=_counts(suites),
        native_counts=dict(_NATIVE_COUNTS),
        changed_definitions=changed,
    )
