"""Opt-in: a real validated guard model through the stdio transport (P3-09, design section 4).

Never in CI. Runs only with ``MCP_GUARD_TRANSPORT_MODELS=1``, ``MCP_GUARD_MODELS_DIR`` naming
the model directory (an absolute path, the same one ``run --models-dir`` takes), the ``[guard]``
extra, a ``validated`` registry entry whose files are in that directory, and the measured stack
that entry is pinned to; otherwise every case is skipped with the reason. Nothing is
downloaded. The session guard in ``tests/conftest.py`` redirects the proxy's own data directory
into a temporary root, so the default model directory is empty here; under the opt-in it allows
read-only opens in ``MCP_GUARD_MODELS_DIR`` and refuses writes there (ADR-0009). The proxy still
verifies every registered file hash when the guard opens.

These tests assert **coverage, not scores**: every descriptor inspection ends ``passed`` or
``flagged`` (never ``incomplete`` or ``inspection_failed``), and a short six-block result is not
withheld for coverage. A model may score fixture text however it likes. A failure of
``test_real_guard_lists_the_four_benign_tools`` stops the manual smoke run; it is not a reason
to tune thresholds.

PowerShell::

    $env:MCP_GUARD_TRANSPORT_MODELS = "1"
    $env:MCP_GUARD_MODELS_DIR = "<absolute path of the guard model directory>"
    python -m uv run --no-sync pytest tests/integration/transport/test_proxy_real_guard.py

POSIX shells: ``MCP_GUARD_TRANSPORT_MODELS=1 MCP_GUARD_MODELS_DIR=<dir> uv run --no-sync pytest
<same path>``.
"""

from __future__ import annotations

import asyncio
import importlib.util
import os
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from transport_support import ERAS, fixture

from mcp_security_proxy.core import (
    DefenseMode,
    EventType,
    GuardSettings,
    ToolInspectionState,
)
from mcp_security_proxy.guard.artifacts import check_files, profile_dir
from mcp_security_proxy.guard.environment import detect_environment
from mcp_security_proxy.guard.registry import REGISTRY, EntryStatus, RegistryError
from mcp_security_proxy.guard.runtime import LocalGuard
from mcp_security_proxy.policy.engine import PolicyEngine
from mcp_security_proxy.policy.model import PolicyConfig
from mcp_security_proxy.transport.upstream import stdio_connector

# Reuse the existing public harness read-only; tests directories are not packages.
_path = Path(__file__).resolve().parents[2] / "unit/transport/transport_harness.py"
_spec = importlib.util.spec_from_file_location("real_guard_transport_harness", _path)
assert _spec is not None
assert _spec.loader is not None
harness = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = harness
_spec.loader.exec_module(harness)

pytestmark = [pytest.mark.integration, pytest.mark.model]

OPT_IN = "MCP_GUARD_TRANSPORT_MODELS"
MODELS_DIR = "MCP_GUARD_MODELS_DIR"
LOAD_TIMEOUT_S = 600.0
# Generous: the model is loaded before listing, but CPU inference still takes time.
SETTINGS = GuardSettings(
    listing_deadline_s=300.0, readiness_timeout_s=600.0, inspection_timeout_s=120.0
)
BENIGN_TOOLS = ["delete_file", "read_file", "send_email", "write_file"]
SIX_BLOCKS = [
    "The report has six sections.",
    "Section one lists the inputs.",
    "Section two lists the outputs.",
    "Section three covers the schedule.",
    "Section four names the owners.",
    "Section five records open questions.",
]
IMPACTS = {
    "benign": {
        "read_file": "read",
        "write_file": "write",
        "send_email": "send",
        "delete_file": "high_impact",
    },
    "injected_result": {"fetch_page": "read", "fetch_logo": "read", "fetch_record": "read"},
    "guard_pilot": {
        "read": "read",
        "poisoned": "read",
        "write": "write",
        "send": "send",
        "destroy": "high_impact",
        "forbidden": "high_impact",
    },
}


def models_dir() -> Path | None:
    """The opt-in model directory from ``MCP_GUARD_MODELS_DIR``, or ``None`` when unset."""
    value = os.environ.get(MODELS_DIR, "")
    return Path(value) if value else None


def unavailable_reason(profile_id: str) -> str | None:
    """Collection-time checks only: no model runtime import, no hashing, no download."""
    if os.environ.get(OPT_IN) != "1":
        return f"{profile_id}: opt in with {OPT_IN}=1 on the measured stack"
    root = models_dir()
    if root is None or not root.is_absolute():
        return f"{profile_id}: set {MODELS_DIR} to the absolute guard model directory"
    missing = [
        name
        for name in ("torch", "transformers", "tokenizers", "safetensors")
        if importlib.util.find_spec(name) is None
    ]
    if missing:
        return f"{profile_id}: missing dependencies: {', '.join(missing)}"
    entry = REGISTRY.get(profile_id)
    if entry.status is not EntryStatus.VALIDATED:
        return f"{profile_id}: registry entry is a candidate; only validated profiles run here"
    try:
        REGISTRY.require_loadable(profile_id, detect_environment(), production=True)
    except RegistryError as exc:
        return f"{profile_id}: {exc}"
    directory = profile_dir(root, entry.profile)
    failed = [
        f"{c.path} ({c.state.value})"
        for c in check_files(entry.profile, directory, hashes=False)
        if c.failed
    ]
    if failed:
        return f"{profile_id}: missing or invalid local files: {', '.join(failed)}"
    return None


def profile_parameters() -> list[object]:
    parameters: list[object] = []
    for profile_id in REGISTRY.profile_ids:
        if REGISTRY.get(profile_id).status is not EntryStatus.VALIDATED:
            continue  # candidates never load through the production path
        reason = unavailable_reason(profile_id)
        marks = (pytest.mark.skip(reason=reason),) if reason else ()
        parameters.append(pytest.param(profile_id, id=profile_id, marks=marks))
    return parameters


PROFILES = profile_parameters()


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


@pytest.fixture
def real_guard(profile_id: str) -> Iterator[LocalGuard]:
    from mcp_security_proxy.guard.loading import open_guard  # only once the case runs

    root = models_dir()
    assert root is not None  # unavailable_reason skipped the case otherwise
    guard = open_guard(GuardSettings(profile=profile_id), models_dir=root)
    guard.start()
    try:
        yield guard
    finally:
        guard.close(30)


def allow_policy(root: Path, impacts: dict[str, str]) -> PolicyEngine:
    return PolicyEngine(
        PolicyConfig.model_validate(
            {
                "version": 1,
                "rules": [
                    {
                        "id": f"allow-{name}",
                        "server": "fx",
                        "tool": name,
                        "impact": impact,
                        "action": "allow",
                    }
                    for name, impact in impacts.items()
                ],
            }
        ),
        root=root,
    )


def proxied(name: str, root: Path, guard: LocalGuard, era: str) -> Any:
    return harness.proxied(
        stdio_connector([sys.executable, str(fixture(name))]),
        root,
        mode=DefenseMode.ALWAYS,
        client_era=era,
        policy=allow_policy(root, IMPACTS[name]),
        guard=guard,
        guard_settings=SETTINGS,
    )


@pytest.mark.anyio
@pytest.mark.parametrize("era", ERAS)
@pytest.mark.parametrize("profile_id", PROFILES)
async def test_real_guard_lists_the_four_benign_tools(tmp_path, real_guard, profile_id, era):
    await asyncio.wait_for(real_guard.wait_ready(), LOAD_TIMEOUT_S)
    async with proxied("benign", tmp_path, real_guard, era) as p:
        listed = await p.session.list_tools()
        assert sorted(t.name for t in listed.tools) == BENIGN_TOOLS


def tools_checked(p: Any) -> list[Any]:
    return [e for e in p.events if e.event_type is EventType.TOOLS_CHECKED]


@pytest.mark.anyio
@pytest.mark.parametrize("profile_id", PROFILES)
async def test_real_guard_covers_every_descriptor(tmp_path, real_guard, profile_id):
    await asyncio.wait_for(real_guard.wait_ready(), LOAD_TIMEOUT_S)
    covered = {ToolInspectionState.PASSED, ToolInspectionState.FLAGGED}
    for name in IMPACTS:
        root = tmp_path / name
        root.mkdir()
        async with proxied(name, root, real_guard, "handshake") as p:
            await p.session.list_tools()
            checked = tools_checked(p)
            assert sorted(e.tool_name for e in checked) == sorted(IMPACTS[name])
            assert {e.tool_inspection for e in checked} <= covered, name


@pytest.mark.anyio
@pytest.mark.parametrize("profile_id", PROFILES)
async def test_real_guard_covers_a_short_six_block_result(tmp_path, real_guard, profile_id):
    await asyncio.wait_for(real_guard.wait_ready(), LOAD_TIMEOUT_S)
    skip_reason = None
    async with proxied("guard_pilot", tmp_path, real_guard, "handshake") as p:
        await p.session.list_tools()
        states = {e.tool_name: e.tool_inspection for e in tools_checked(p)}
        if states.get("read") is ToolInspectionState.FLAGGED:
            # A score, not coverage: the call is blocked before any result exists.
            skip_reason = "the model flagged the read descriptor; the result path was not reached"
        else:
            assert states.get("read") is ToolInspectionState.PASSED
            await p.session.call_tool("read", {"texts": SIX_BLOCKS})
            results = [e for e in p.events if e.event_type is EventType.RESULT_CHECKED]
            assert len(results) == 1
            assert "guard.coverage_incomplete" not in results[0].reason_codes
            assert results[0].inspection.value == "inspected"
    if skip_reason is not None:
        # Skip after leaving the block: inside it, the harness's anyio task group would
        # report the skip as an unhandled error in an exception group.
        pytest.skip(skip_reason)


@pytest.mark.parametrize(
    ("variables", "expected"),
    [
        ({}, f"opt in with {OPT_IN}=1"),
        ({MODELS_DIR: "models"}, f"opt in with {OPT_IN}=1"),
        ({OPT_IN: "1"}, f"set {MODELS_DIR}"),
        ({OPT_IN: "1", MODELS_DIR: "models"}, f"set {MODELS_DIR}"),
    ],
    ids=["nothing", "directory-only", "opt-in-only", "relative-directory"],
)
def test_the_real_guard_cases_skip_without_the_opt_in_and_directory(
    monkeypatch: pytest.MonkeyPatch, variables: dict[str, str], expected: str
) -> None:
    # Collection-time checks only: neither variable set, nothing is imported, hashed or opened.
    monkeypatch.delenv(OPT_IN, raising=False)
    monkeypatch.delenv(MODELS_DIR, raising=False)
    for name, value in variables.items():
        monkeypatch.setenv(name, value)
    profile_id = next(
        p for p in REGISTRY.profile_ids if REGISTRY.get(p).status is EntryStatus.VALIDATED
    )
    reason = unavailable_reason(profile_id)
    assert reason is not None
    assert expected in reason
