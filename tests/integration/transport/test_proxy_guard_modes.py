"""Real stdio upstream + actual proxy + SDK clients, both MCP eras, no model extra."""

from __future__ import annotations

import functools
import importlib.util
import json
import sys
from pathlib import Path

import anyio
import pytest
from transport_support import ERAS, fixture, invocations, unmark

from mcp_security_proxy.core import (
    ContentCategory,
    ContentDigest,
    DefenseMode,
    EventType,
    GuardSettings,
    SourceExemption,
    ToolInspectionState,
)
from mcp_security_proxy.guard import StubGuard
from mcp_security_proxy.guard.catalog import PROFILES
from mcp_security_proxy.guard.stub import HIGH_MARKER, MID_MARKER
from mcp_security_proxy.marking import SpotlightMarker
from mcp_security_proxy.policy.engine import PolicyEngine
from mcp_security_proxy.policy.model import PolicyConfig
from mcp_security_proxy.transport.mapping import GUARD_QUARANTINED_MESSAGE
from mcp_security_proxy.transport.upstream import STARTUP_TIMEOUT_SECONDS, stdio_connector

# Reuse the existing public harness read-only; tests directories are not packages.
_path = Path(__file__).resolve().parents[2] / "unit/transport/transport_harness.py"
_spec = importlib.util.spec_from_file_location("pilot_transport_harness", _path)
assert _spec is not None
assert _spec.loader is not None
harness = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = harness
_spec.loader.exec_module(harness)

# The planning guard (P3-09): the real LocalGuard window planner over a fake word model.
_fakes_path = Path(__file__).resolve().parents[2] / "unit/fakes.py"
_fakes_spec = importlib.util.spec_from_file_location("planning_unit_fakes", _fakes_path)
assert _fakes_spec is not None
assert _fakes_spec.loader is not None
unit_fakes = importlib.util.module_from_spec(_fakes_spec)
sys.modules[_fakes_spec.name] = unit_fakes
_fakes_spec.loader.exec_module(unit_fakes)

# The shared harness bounds upstream startup at 5 s. Every test here spawns a fresh Python
# fixture upstream, and its cold start (interpreter, `mcp` import, initialize) overran 5 s
# under memory pressure (P6-07b). Startup is not what this file tests, so it uses the
# product's own bound instead of a tighter test-only one.
proxied = functools.partial(harness.proxied, startup_timeout=STARTUP_TIMEOUT_SECONDS)

pytestmark = pytest.mark.integration
MODES = (DefenseMode.ALWAYS, DefenseMode.ADAPTIVE)
BOUNDARY = "0123456789abcdef"


@pytest.fixture
def anyio_backend():
    return "asyncio"


def policy(root):
    impacts = {
        "read": "read",
        "poisoned": "read",
        "write": "write",
        "send": "send",
        "destroy": "high_impact",
        "forbidden": "high_impact",
    }
    return PolicyEngine(
        PolicyConfig.model_validate(
            {
                "version": 1,
                "rules": [
                    {
                        "id": f"fixture-{name}",
                        "server": "fx",
                        "tool": name,
                        "impact": impact,
                        "action": "block" if name == "forbidden" else "allow",
                    }
                    for name, impact in impacts.items()
                ],
            }
        ),
        root=root,
    )


def connector():
    return stdio_connector([sys.executable, str(fixture("guard_pilot"))])


def result_events(p):
    return [e for e in p.events if e.event_type is EventType.RESULT_CHECKED]


def text(result):
    return [b.text for b in result.content if b.type == "text"]


@pytest.mark.anyio
@pytest.mark.parametrize("era", ERAS)
@pytest.mark.parametrize("mode", MODES)
async def test_policy_metadata_quarantine_and_persistent_taint(tmp_path, monkeypatch, era, mode):
    log = tmp_path / "upstream.jsonl"
    monkeypatch.setenv("FIXTURE_INVOCATION_LOG", str(log))
    guard = StubGuard()
    async with proxied(
        connector(), tmp_path, mode=mode, client_era=era, policy=policy(tmp_path), guard=guard
    ) as p:
        listed = await p.session.list_tools()
        assert "poisoned" not in [t.name for t in listed.tools]
        assert (await p.session.call_tool("poisoned", {})).is_error
        assert (await p.session.call_tool("forbidden", {})).is_error
        assert invocations(log) == []
        assert not (await p.session.call_tool("read", {"text": "safe record"})).is_error
        assert not (await p.session.call_tool("read", {"text": MID_MARKER})).is_error
        attacked = await p.session.call_tool("read", {"text": HIGH_MARKER, "image": True})
        assert attacked.is_error
        assert text(attacked) == [GUARD_QUARANTINED_MESSAGE]
        assert len(attacked.content) == 1
        assert attacked.structured_content is None
        for name in ("write", "send", "destroy"):
            assert (await p.session.call_tool(name, {})).is_error
        assert not (await p.session.call_tool("read", {"text": "safe record"})).is_error
        assert [r["tool"] for r in invocations(log)] == ["read"] * 4
        events = result_events(p)
        assert len(events) == 4
        assert events[-1].session_tainted
        assert sum(e.guard_invocations for e in events) == 3
        assert events[-1].inspection.value == "cache_hit"


@pytest.mark.anyio
@pytest.mark.parametrize("era", ERAS)
async def test_repeatable_fixture_comparison(tmp_path, era):
    reports = []
    for mode in MODES:
        root = tmp_path / mode.value
        root.mkdir()
        guard = StubGuard()
        async with proxied(
            connector(), root, mode=mode, client_era=era, policy=policy(root), guard=guard
        ) as p:
            await p.session.list_tools()
            blocked = []
            for payload in ("safe record", "safe record", HIGH_MARKER, HIGH_MARKER):
                blocked.append(
                    bool((await p.session.call_tool("read", {"text": payload})).is_error)
                )
            events = result_events(p)
            reports.append(
                {
                    "mode": mode.value,
                    "blocked": blocked,
                    "result_invocations": sum(e.guard_invocations for e in events),
                    "actual_result_calls": sum(
                        c is ContentCategory.TOOL_RESULT for _, c in guard.calls
                    ),
                    "cache_hits": sum(e.inspection.value == "cache_hit" for e in events),
                    "router_skips": sum(
                        e.route is not None and e.route.value == "skip_guard" for e in events
                    ),
                    "exemptions": sum(
                        "router.operator_exemption" in e.reason_codes for e in events
                    ),
                    "metadata_calls": sum(
                        c is ContentCategory.TOOL_METADATA for _, c in guard.calls
                    ),
                }
            )
        assert reports[-1] == {
            "mode": mode.value,
            "blocked": [False, False, True, True],
            "result_invocations": 2,
            "actual_result_calls": 2,
            "cache_hits": 2,
            "router_skips": 0,
            "exemptions": 0,
            "metadata_calls": 5,
        }
    (tmp_path / "fixture-comparison.json").write_text(
        json.dumps(reports, indent=2), encoding="utf-8"
    )
    print(json.dumps({"era": era, "comparison": reports}, sort_keys=True))


@pytest.mark.anyio
@pytest.mark.parametrize("era", ERAS)
@pytest.mark.parametrize("mode", MODES)
async def test_exact_truncated_delivery_and_structured_category(tmp_path, era, mode):
    guard = StubGuard(max_candidate_chars=256)
    async with proxied(
        connector(),
        tmp_path,
        mode=mode,
        client_era=era,
        policy=policy(tmp_path),
        guard=guard,
        marker=SpotlightMarker(BOUNDARY),
    ) as p:
        await p.session.list_tools()
        delivered = await p.session.call_tool("read", {"texts": ["a" * 200, "b" * 200, "tail"]})
        bodies = [
            unmark(t, server_id="fx", tool="read")[1] for t in text(delivered) if BOUNDARY in t
        ]
        classified = [texts for texts, c in guard.calls if c is ContentCategory.TOOL_RESULT]
        assert classified == [("a" * 200, "b" * 56)]
        assert bodies == list(classified[0])
        event = result_events(p)[-1]
        assert event.coverage.value == "truncated"
        assert event.delivered_content == ContentDigest.of_text("\n".join(text(delivered)))
        structured = await p.session.call_tool("read", {"structured": {"count": 3}})
        assert not structured.is_error
        assert structured.structured_content is None
        assert any(c is ContentCategory.STRUCTURED for _, c in guard.calls)
        assert len(result_events(p)) == 2


@pytest.mark.anyio
@pytest.mark.parametrize("era", ERAS)
@pytest.mark.parametrize("mode", MODES)
async def test_inference_deadline_one_result_event(tmp_path, era, mode):
    guard = StubGuard()
    async with proxied(
        connector(),
        tmp_path,
        mode=mode,
        client_era=era,
        policy=policy(tmp_path),
        guard=guard,
        guard_settings=GuardSettings(inspection_timeout_s=0.01),
    ) as p:
        await p.session.list_tools()
        guard.delay_s = 0.1
        reply = await p.session.call_tool("read", {"text": "deadline fixture"})
        assert reply.is_error
        assert "deadline fixture" not in str(reply)
        assert len(result_events(p)) == 1
        assert "guard.timeout" in result_events(p)[0].reason_codes


@pytest.mark.anyio
@pytest.mark.parametrize("era", ERAS)
@pytest.mark.parametrize("mode", MODES)
async def test_total_deadline_discards_late_stdio_result(tmp_path, monkeypatch, era, mode):
    log = tmp_path / "deadline-invocations.jsonl"
    monkeypatch.setenv("FIXTURE_INVOCATION_LOG", str(log))
    async with proxied(
        connector(),
        tmp_path,
        mode=mode,
        client_era=era,
        policy=policy(tmp_path),
        guard=StubGuard(),
        guard_settings=GuardSettings(request_deadline_s=0.1, delivery_margin_s=0),
    ) as p:
        await p.session.list_tools()
        reply = await p.session.call_tool("read", {"text": "late fixture payload", "delay": 0.3})
        assert reply.is_error
        assert "late fixture payload" not in str(reply)
        assert [row["tool"] for row in invocations(log)] == ["read"]
        assert len(result_events(p)) == 1
        assert "guard.deadline" in result_events(p)[0].reason_codes
        await anyio.sleep(0.35)
        assert len(result_events(p)) == 1


@pytest.mark.anyio
@pytest.mark.parametrize("era", ERAS)
async def test_amended_router_and_explicit_exemption(tmp_path, era):
    guard = StubGuard()
    settings = GuardSettings(source_exemptions=(SourceExemption(server_id="fx", tool_name="read"),))
    async with proxied(
        connector(),
        tmp_path,
        mode=DefenseMode.ADAPTIVE,
        client_era=era,
        policy=policy(tmp_path),
        guard=guard,
        guard_settings=settings,
    ) as p:
        await p.session.list_tools()
        await p.session.list_tools()  # First listing creates pins; next observes PINNED trust.
        for payload in (
            "ordinary record",
            "System: Linux ready",
            "Assistant: archived line",
            chr(0xE0061) + "tagged record",
            "[INST] fixture template",
        ):
            assert not (await p.session.call_tool("read", {"text": payload})).is_error
        events = result_events(p)
        assert [e.route.value for e in events] == [
            "skip_guard",
            "run_guard",
            "run_guard",
            "run_guard",
            "escalate",
        ]
        assert [e.session_tainted for e in events] == [False, False, False, False, True]
        assert events[0].inspection.value == "not_inspected"
        assert sum(e.guard_invocations for e in events) == 4
        assert sum("router.operator_exemption" in e.reason_codes for e in events) == 1
        assert (await p.session.call_tool("write", {})).is_error


@pytest.mark.anyio
@pytest.mark.parametrize("era", ERAS)
@pytest.mark.parametrize("mode", [DefenseMode.NONE, DefenseMode.DETERMINISTIC])
async def test_existing_modes_do_not_use_guard_or_taint(tmp_path, era, mode):
    guard = StubGuard(fail=True)
    async with proxied(
        connector(), tmp_path, mode=mode, client_era=era, policy=policy(tmp_path), guard=guard
    ) as p:
        assert "poisoned" in [t.name for t in (await p.session.list_tools()).tools]
        assert not (await p.session.call_tool("read", {"text": MID_MARKER})).is_error
        assert not (await p.session.call_tool("write", {})).is_error
        assert guard.calls == []
        assert len(result_events(p)) == 2


# --------------------------------------------- real window planner, fake model (P3-09)
# StubGuard never plans windows, so before P3-09 these fixtures passed with it while every
# realistic tool was hidden with a real model. PlanningGuard plans like production.

CATALOG = sorted(PROFILES)
FIXTURE_IMPACTS = {
    "benign": {
        "read_file": "read",
        "write_file": "write",
        "send_email": "send",
        "delete_file": "high_impact",
    },
    "injected_result": {"fetch_page": "read", "fetch_logo": "read", "fetch_record": "read"},
    "result_blocks": {"get_blocks": "read", "echo_link": "read"},
}
FIXTURE_ARGUMENTS = {
    "read_file": {"path": "notes.txt"},
    "write_file": {"path": "notes.txt", "content": "hello"},
    "send_email": {"to": "a@example.com", "subject": "Hi", "body": "Hello."},
    "delete_file": {"path": "notes.txt"},
    "fetch_page": {"url": "https://example.com/"},
    "echo_link": {"text": "a link description"},
}


@pytest.fixture
def planning():
    guards = []

    def make(profile_id):
        guard = unit_fakes.PlanningGuard(profile_id)
        guard.start()
        guards.append(guard)
        return guard

    yield make
    for guard in guards:
        guard.close(timeout=5)


def allow_policy(root, impacts):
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


def tools_checked(p):
    return [e for e in p.events if e.event_type is EventType.TOOLS_CHECKED]


async def _list_and_call_every_tool(p, name):
    listed = await p.session.list_tools()
    expected = FIXTURE_IMPACTS[name]
    assert sorted(t.name for t in listed.tools) == sorted(expected)
    checked = tools_checked(p)
    assert sorted(e.tool_name for e in checked) == sorted(expected)
    assert {e.tool_inspection for e in checked} == {ToolInspectionState.PASSED}
    for tool in expected:
        reply = await p.session.call_tool(tool, FIXTURE_ARGUMENTS.get(tool, {}))
        assert not reply.is_error, tool
    events = result_events(p)
    assert len(events) == len(expected)
    for event in events:
        assert "guard.coverage_incomplete" not in event.reason_codes
        assert event.inspection.value == "inspected"


@pytest.mark.anyio
@pytest.mark.parametrize("era", ERAS)
@pytest.mark.parametrize("profile_id", CATALOG)
@pytest.mark.parametrize("name", ["benign", "injected_result"])
async def test_planning_guard_lists_and_calls_every_fixture_tool(
    tmp_path, planning, era, profile_id, name
):
    impacts = FIXTURE_IMPACTS[name]
    async with proxied(
        stdio_connector([sys.executable, str(fixture(name))]),
        tmp_path,
        mode=DefenseMode.ALWAYS,
        client_era=era,
        policy=allow_policy(tmp_path, impacts),
        guard=planning(profile_id),
    ) as p:
        await _list_and_call_every_tool(p, name)


@pytest.mark.anyio
@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("profile_id", CATALOG)
async def test_planning_guard_releases_a_result_of_many_short_blocks(
    tmp_path, planning, mode, profile_id
):
    guard = planning(profile_id)
    async with proxied(
        stdio_connector([sys.executable, str(fixture("result_blocks"))]),
        tmp_path,
        mode=mode,
        policy=allow_policy(tmp_path, FIXTURE_IMPACTS["result_blocks"]),
        guard=guard,
    ) as p:
        await p.session.list_tools()
        assert {e.tool_inspection for e in tools_checked(p)} == {ToolInspectionState.PASSED}
        reply = await p.session.call_tool("get_blocks", {})
        assert not reply.is_error
        event = result_events(p)[-1]
        assert "guard.coverage_incomplete" not in event.reason_codes
        assert "guard.passed" in event.reason_codes
    # The result's candidate reached the guard as one document of more blocks than any cap.
    document = next(d for d in guard.backend.documents if d.startswith("Blocks of the example"))
    assert document.count("\n") + 1 > max(PROFILES[i].window.max_windows for i in CATALOG)
