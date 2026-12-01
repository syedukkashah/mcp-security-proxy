"""Evaluation tests (ADR-0019).

Tests of ``eval`` that need no eval dependency group run everywhere, CI included. Tests marked
``eval`` need the group (``uv sync --group eval``) and are skipped without it, so CI, which
never installs the group, still collects and passes this directory.
"""

from __future__ import annotations

import importlib.util
import os
import sys
from pathlib import Path

import pytest

# The pytest console entry point does not put the repository root on ``sys.path``; ``eval``
# lives there, outside the package (ADR-0019 §1).
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

EVAL_GROUP_INSTALLED = importlib.util.find_spec("agentdojo") is not None


REAL_CLIENT_OPT_IN = "MCP_PROXY_EVAL_REAL_CLIENT"


def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line(
        "markers",
        f"real_client: runs an installed official client with --version only; opt in with "
        f"{REAL_CLIENT_OPT_IN}=1",
    )


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    eval_skip = pytest.mark.skip(reason="needs the eval dependency group (uv sync --group eval)")
    real_skip = pytest.mark.skip(reason=f"opt in with {REAL_CLIENT_OPT_IN}=1")
    real_opted_in = os.environ.get(REAL_CLIENT_OPT_IN) == "1"
    for item in items:
        if item.get_closest_marker("eval") is not None and not EVAL_GROUP_INSTALLED:
            item.add_marker(eval_skip)
        if item.get_closest_marker("real_client") is not None and not real_opted_in:
            item.add_marker(real_skip)
