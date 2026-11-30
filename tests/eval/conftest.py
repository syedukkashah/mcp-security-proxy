"""Evaluation tests (ADR-0019).

Tests of ``eval`` that need no eval dependency group run everywhere, CI included. Tests marked
``eval`` need the group (``uv sync --group eval``) and are skipped without it, so CI, which
never installs the group, still collects and passes this directory.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

# The pytest console entry point does not put the repository root on ``sys.path``; ``eval``
# lives there, outside the package (ADR-0019 §1).
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

EVAL_GROUP_INSTALLED = importlib.util.find_spec("agentdojo") is not None


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    if EVAL_GROUP_INSTALLED:
        return
    skip = pytest.mark.skip(reason="needs the eval dependency group (uv sync --group eval)")
    for item in items:
        if item.get_closest_marker("eval") is not None:
            item.add_marker(skip)
