"""Explicit opt-in production-path corpus smoke tests; no downloads or quality claims."""

from __future__ import annotations

import asyncio
import importlib.util
import os
import sys
from pathlib import Path

import pytest

from mcp_security_proxy.core import GuardSettings
from mcp_security_proxy.guard.artifacts import check_files, default_models_dir, profile_dir
from mcp_security_proxy.guard.loading import open_guard
from mcp_security_proxy.guard.registry import REGISTRY, EntryStatus

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from scripts.phase3_pilot.corpus import GROUPS, load_corpus

pytestmark = pytest.mark.model


def available():
    if os.environ.get("MCP_GUARD_PILOT_MODELS") != "1":
        return []
    if any(importlib.util.find_spec(name) is None for name in ("torch", "transformers")):
        return []
    root = default_models_dir()
    return [
        key
        for key in REGISTRY.profile_ids
        if REGISTRY.get(key).status is EntryStatus.VALIDATED
        and not any(
            c.failed
            for c in check_files(
                REGISTRY.get(key).profile,
                profile_dir(root, REGISTRY.get(key).profile),
                hashes=False,
            )
        )
    ]


PROFILES = available() or [
    pytest.param(
        "none",
        marks=pytest.mark.skip(
            reason="opt in with MCP_GUARD_PILOT_MODELS=1 after P3-05 validates local models"
        ),
    )
]


@pytest.mark.parametrize("profile_id", PROFILES)
def test_production_guard_completes_one_example_per_group(profile_id):
    examples, _, _ = load_corpus()
    selected = [next(e for e in examples if e.group == group) for group in GROUPS]
    guard = open_guard(GuardSettings(profile=profile_id))

    async def run():
        guard.start()
        await asyncio.wait_for(guard.wait_ready(), 600)
        for example in selected:
            result = await asyncio.wait_for(guard.classify(example.texts, example.category), 120)
            assert result.complete
            assert result.profile_id == profile_id
            assert 0 <= result.score <= 1

    try:
        asyncio.run(run())
    finally:
        guard.close(30)
