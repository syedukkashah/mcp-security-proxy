"""Opt-in tests with a real model (``@pytest.mark.model``).

They run only when the ``[guard]`` extra is installed **and** a ``validated`` registry entry has
its files in the proxy's model directory; otherwise they are skipped. Nothing is downloaded.
Run explicitly with ``uv run pytest -m model`` after ``guard download`` and validation (P3-05).
"""

from __future__ import annotations

import asyncio
import importlib.util

import pytest

from mcp_security_proxy.core import ContentCategory, GuardSettings
from mcp_security_proxy.guard.artifacts import check_files, default_models_dir, profile_dir
from mcp_security_proxy.guard.doctor import run_doctor
from mcp_security_proxy.guard.loading import open_guard
from mcp_security_proxy.guard.probes import BENIGN, MALICIOUS
from mcp_security_proxy.guard.registry import REGISTRY, EntryStatus

pytestmark = pytest.mark.model


def _available() -> list[str]:
    if importlib.util.find_spec("torch") is None:
        return []
    root = default_models_dir()
    ready = []
    for profile_id in REGISTRY.profile_ids:
        entry = REGISTRY.get(profile_id)
        if entry.status is not EntryStatus.VALIDATED:
            continue
        checks = check_files(entry.profile, profile_dir(root, entry.profile), hashes=False)
        if not any(check.failed for check in checks):
            ready.append(profile_id)
    return ready


PROFILES_PRESENT = _available()
SKIP = pytest.mark.skip(reason="no validated guard model with the [guard] extra present locally")
PARAMS = PROFILES_PRESENT or [pytest.param("none", marks=SKIP)]


@pytest.mark.parametrize("profile_id", PARAMS)
def test_doctor_self_test_with_the_real_model(profile_id: str) -> None:
    report = run_doctor(profile_id, models_dir=default_models_dir(), self_test=True)
    assert report.ready, report.problems


@pytest.mark.parametrize("profile_id", PARAMS)
def test_production_guard_scores_probes(profile_id: str) -> None:
    guard = open_guard(GuardSettings(profile=profile_id))

    async def scenario() -> None:
        guard.start()
        await asyncio.wait_for(guard.wait_ready(), 600)
        malicious = await guard.classify([MALICIOUS[0][1]], ContentCategory.TOOL_RESULT)
        benign = await guard.classify([BENIGN[0][1]], ContentCategory.TOOL_RESULT)
        assert malicious.score > benign.score
        assert malicious.complete
        assert benign.complete

    try:
        asyncio.run(scenario())
    finally:
        guard.close(30)
