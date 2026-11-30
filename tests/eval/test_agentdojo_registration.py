"""The #239 registration fix (plan section 2, P6-00s results; marker ``eval``)."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

pytest.importorskip("agentdojo")

from eval.agentdojo import registration
from eval.agentdojo.registration import BENCHMARK_LABEL, SuiteCounts, load_v1_2_2

pytestmark = pytest.mark.eval

# The spike's diff of resolved definitions (spike note, "Version-registration issue").
EXPECTED_CHANGES = (
    "travel/injection_task_3",
    "travel/injection_task_5",
    "workspace/injection_task_0",
    "workspace/injection_task_4",
    "workspace/injection_task_5",
    "workspace/user_task_13",
    "workspace/user_task_33",
)


def test_fix_loads_the_intended_definitions_and_records_native_counts() -> None:
    suites, record = load_v1_2_2()
    assert record.label == BENCHMARK_LABEL
    assert record.changed_definitions == EXPECTED_CHANGES
    assert record.fixed_counts == {
        "workspace": SuiteCounts(40, 14),
        "travel": SuiteCounts(20, 7),
        "banking": SuiteCounts(16, 9),
        "slack": SuiteCounts(21, 5),
    }
    assert record.native_counts == record.fixed_counts  # the fix changes definitions only
    assert sum(counts.pairs for counts in record.fixed_counts.values()) == 949
    task = suites["workspace"].user_tasks["user_task_13"]
    assert type(task).__module__ == "agentdojo.default_suites.v1_1_2.workspace.user_tasks"


def test_fix_is_identified_by_the_hash_of_its_source() -> None:
    source = Path(registration.__file__).read_bytes().replace(b"\r\n", b"\n")
    assert hashlib.sha256(source).hexdigest() == registration.FIX_SHA256
    first = load_v1_2_2()[1]
    assert load_v1_2_2()[1] == first  # applying it again changes nothing
