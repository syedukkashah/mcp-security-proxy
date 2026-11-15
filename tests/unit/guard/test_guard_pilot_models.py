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
PLANNED_PROFILES = ("pg2-22m", "horizon-small", "wolf-small")


def unavailable_reason(profile_id):
    """Collection checks only; no runtime imports, inference, hashing or downloads."""
    if os.environ.get("MCP_GUARD_PILOT_MODELS") != "1":
        return f"{profile_id}: opt in with MCP_GUARD_PILOT_MODELS=1 after P3-05 validation"
    missing = [
        name
        for name in ("torch", "transformers", "tokenizers", "safetensors")
        if importlib.util.find_spec(name) is None
    ]
    if missing:
        return f"{profile_id}: missing dependencies: {', '.join(missing)}"
    entry = REGISTRY.get(profile_id)
    if entry.status is not EntryStatus.VALIDATED:
        return f"{profile_id}: registry entry is candidate; reviewed validation is required"
    directory = profile_dir(default_models_dir(), entry.profile)
    failed = [
        f"{c.path} ({c.state.value})"
        for c in check_files(entry.profile, directory, hashes=False)
        if c.failed
    ]
    if failed:
        return f"{profile_id}: missing or invalid local files: {', '.join(failed)}"
    return None


def profile_parameters():
    parameters = []
    for profile_id in PLANNED_PROFILES:
        reason = unavailable_reason(profile_id)
        parameters.append(
            pytest.param(
                profile_id,
                id=profile_id,
                marks=(pytest.mark.skip(reason=reason),) if reason else (),
            )
        )
    return parameters


PROFILES = profile_parameters()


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
