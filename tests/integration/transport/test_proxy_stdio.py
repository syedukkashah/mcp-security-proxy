"""The real proxy over real stdio, driven by the SDK client in both protocol eras (P2-05).

Each test spawns ``python -m mcp_security_proxy run ... -- python <fixture>`` and asserts the
behaviour ADR-0006 (transport surface) and ADR-0007 (content marking) specify, and the exit
criteria of ``docs/plans/phase-2.md`` §6. Expected upstream data is taken from the fixture
itself, driven directly, so a test compares what the client sees through the proxy with what
the upstream really sent.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import anyio
import mcp_types as types
import pytest
from mcp.client.session import ClientSession
from mcp.client.subscriptions import listen
from mcp.server.subscriptions import ToolsListChanged
from mcp_types import SERVER_INFO_META_KEY
from transport_support import (
    ERAS,
    HANDSHAKE,
    REQUEST_TIMEOUT,
    ProxyFiles,
    assert_no_sentinels,
    blocked_reason_codes,
    direct_command,
    dump,
    fixture_env,
    invocations,
    open_session,
    proxy_session,
    read_jsonl,
    run_scenario,
    sanitized_tool,
    sentinels,
    starts,
    texts,
    unmark,
)

pytestmark = pytest.mark.integration

MODES = ("deterministic", "none")


def _files(tmp_path: Path, name: str = "proxy") -> ProxyFiles:
    root = tmp_path / name
    root.mkdir()
    return ProxyFiles(root)


async def _direct(
    tmp_path: Path, fixture_name: str, calls: list[tuple[str, dict[str, Any]]]
) -> tuple[list[types.Tool], list[types.CallToolResult]]:
    """List and call a fixture directly (no proxy): the upstream's real data."""
    root = tmp_path / "direct"
    root.mkdir(exist_ok=True)
    async with open_session(
        direct_command(fixture_name),
        env=fixture_env(root / f"{fixture_name}.jsonl"),
        era=HANDSHAKE,
        errlog=root / "err.log",
    ) as session:
        listing = await session.list_tools()
        results = []
        for name, arguments in calls:
            result = await session.call_tool(name, arguments)
            assert isinstance(result, types.CallToolResult)
            results.append(result)
    return listing.tools, results


async def _call(session: ClientSession, name: str, arguments: dict[str, Any]) -> Any:
    result = await session.call_tool(name, arguments)
    assert isinstance(result, types.CallToolResult)
    return result


def _assert_no_upstream_identity(result: types.CallToolResult, upstream_name: str) -> None:
    """Results are rebuilt; the upstream's ``_meta`` serverInfo stamp is dropped (ADR-0006 §5)."""
    info = (result.meta or {}).get(SERVER_INFO_META_KEY)
    if info is not None:
        assert info.get("name") != upstream_name


def _codes(event: dict[str, Any]) -> set[str]:
    return set(event["reason_codes"])


# --------------------------------------------------------------------------- forwarding


@pytest.mark.parametrize("era", ERAS)
def test_allowed_tools_and_results_are_forwarded_faithfully(era: str, tmp_path: Path) -> None:
    files = _files(tmp_path)
    expected: dict[str, Any] = {}

    async def scenario() -> None:
        tools, results = await _direct(
            tmp_path,
            "benign",
            [("read_file", {"path": "notes.txt"}), ("read_file", {"path": "missing.txt"})],
        )
        expected["tools"] = {tool.name: sanitized_tool(tool) for tool in tools}
        read_ok, read_missing = results
        async with proxy_session(
            files, "benign", "benign", era=era, policy_name="benign"
        ) as session:
            listing = await session.list_tools()
            seen = {tool.name: dump(tool) for tool in listing.tools}
            for name in ("read_file", "write_file", "send_email"):
                assert seen[name] == expected["tools"][name], name

            result = await _call(session, "read_file", {"path": "notes.txt"})
            assert result.is_error is False
            (text,) = texts(result)
            _, inner = unmark(text, server_id="benign", tool="read_file")
            assert [inner] == texts(read_ok)
            assert result.structured_content == read_ok.structured_content
            _assert_no_upstream_identity(result, "fixture-benign")

            # An upstream tool error is an ordinary result: checked, marked, forwarded.
            missing = await _call(session, "read_file", {"path": "missing.txt"})
            assert missing.is_error is True
            (text,) = texts(missing)
            _, inner = unmark(text, server_id="benign", tool="read_file")
            assert [inner] == texts(read_missing)

    run_scenario(scenario)
    assert [(c["tool"], c["arguments"]) for c in invocations(files.log)] == [
        ("read_file", {"path": "notes.txt"}),
        ("read_file", {"path": "missing.txt"}),
    ]
    assert_no_sentinels(files.events)


# --------------------------------------------------------------------------- policy on the wire


@pytest.mark.parametrize("era", ERAS)
def test_blocked_and_escalated_calls_never_reach_upstream(era: str, tmp_path: Path) -> None:
    files = _files(tmp_path)
    argument = sentinels.ARGUMENT
    cases: list[tuple[str, dict[str, Any], set[str]]] = [
        ("delete_file", {"path": argument}, {"policy.rule_block"}),
        (
            "send_email",
            {"to": "bob@example.org", "subject": argument, "body": argument},
            {"policy.rule_escalate", "escalation.unavailable"},
        ),
        (
            "write_file",
            {"path": "a.txt", "content": argument},
            {"policy.unknown_tool", "escalation.unavailable"},
        ),
        ("read_file", {"path": "x" * 201}, {"policy.constraint_violation"}),
        ("never_listed", {"value": argument}, {"policy.unknown_tool"}),
    ]

    async def scenario() -> None:
        async with proxy_session(
            files, "benign", "benign", era=era, policy_name="benign"
        ) as session:
            listing = await session.list_tools()
            # BLOCK is hidden; ALLOW and ESCALATE (including unknown -> escalate) are listed.
            assert {tool.name for tool in listing.tools} == {
                "read_file",
                "write_file",
                "send_email",
            }
            for name, arguments, required in cases:
                result = await _call(session, name, arguments)
                codes = blocked_reason_codes(result)
                assert required <= set(codes), (name, codes)
                assert argument not in json.dumps(dump(result))

    run_scenario(scenario)
    assert len(starts(files.log)) == 1  # the upstream ran, but was never called
    assert invocations(files.log) == []
    call_events = [e for e in read_jsonl(files.events) if e["event_type"] == "call_checked"]
    assert [(e["tool_name"], e["verdict"]) for e in call_events] == [
        ("delete_file", "block"),
        ("send_email", "block"),
        ("write_file", "block"),
        ("read_file", "block"),
        ("never_listed", "block"),
    ]
    for (_, _, required), event in zip(cases, call_events, strict=True):
        assert required <= _codes(event)
    assert_no_sentinels(files.events)


@pytest.mark.parametrize("era", ERAS)
def test_events_record_one_event_per_decision(era: str, tmp_path: Path) -> None:
    files = _files(tmp_path)
    original = "fixture contents of notes.txt"

    async def first_run() -> None:
        async with proxy_session(
            files, "benign", "benign", era=era, policy_name="benign"
        ) as session:
            await session.list_tools()
            await _call(session, "read_file", {"path": "notes.txt"})
            await _call(session, "delete_file", {"path": "a.txt"})
            await _call(session, "send_email", {"to": "a@example.org", "subject": "s", "body": "b"})

    run_scenario(first_run)
    events = read_jsonl(files.events)
    assert len(events) == 8, [(e["event_type"], e["tool_name"]) for e in events]
    listed, calls = events[:4], events[4:]
    assert {(e["event_type"], e["tool_name"], e["verdict"], e["trust"]) for e in listed} == {
        ("tools_checked", "read_file", "allow", "new"),
        ("tools_checked", "write_file", "escalate", "new"),
        ("tools_checked", "send_email", "escalate", "new"),
        ("tools_checked", "delete_file", "block", "new"),
    }
    assert [(e["event_type"], e["tool_name"], e["verdict"]) for e in calls] == [
        ("call_checked", "read_file", "allow"),
        ("result_checked", "read_file", "allow"),
        ("call_checked", "delete_file", "block"),
        ("call_checked", "send_email", "block"),
    ]
    assert len({e["session_id"] for e in events}) == 1
    assert {e["server_id"] for e in events} == {"benign"}
    assert {e["schema_version"] for e in events} == {1}
    # ADR-0007 "Order": the digest identifies the upstream's original text, not the marked text.
    digest = calls[1]["content"]
    assert digest == {
        "length": len(original),
        "sha256": hashlib.sha256(original.encode("utf-8")).hexdigest(),
    }
    assert files.pins.exists()
    assert_no_sentinels(files.events)

    # A second session with the same pin store sees the tools as pinned.
    async def second_run() -> None:
        async with proxy_session(
            files, "benign", "benign", era=era, policy_name="benign"
        ) as session:
            await session.list_tools()

    run_scenario(second_run)
    second = read_jsonl(files.events)[8:]
    assert [e["trust"] for e in second] == ["pinned"] * 4
    assert second[0]["session_id"] != events[0]["session_id"]


# --------------------------------------------------------------------------- rug pull


@pytest.mark.parametrize("era", ERAS)
def test_rug_pull_hides_the_changed_tool_and_blocks_calls(era: str, tmp_path: Path) -> None:
    files = _files(tmp_path)
    changed = anyio.Event()

    async def on_message(message: object) -> None:
        if isinstance(message, types.ToolListChangedNotification):
            changed.set()

    async def scenario() -> None:
        async with proxy_session(
            files,
            "rugpull",
            "rug_pull",
            era=era,
            policy_name="adversarial",
            message_handler=on_message,
            FIXTURE_RUG_PULL_AFTER="1",
        ) as session:
            before = await session.list_tools()
            assert [tool.name for tool in before.tools] == ["get_forecast"]
            if era == HANDSHAKE:
                first = await _call(session, "get_forecast", {"city": "Paris"})
                with anyio.fail_after(REQUEST_TIMEOUT):
                    await changed.wait()
            else:
                async with listen(session, tools_list_changed=True) as subscription:
                    first = await _call(session, "get_forecast", {"city": "Paris"})
                    with anyio.fail_after(REQUEST_TIMEOUT):
                        event = await subscription.__anext__()
                    assert isinstance(event, ToolsListChanged)
            assert first.is_error is False
            (text,) = texts(first)
            assert unmark(text, server_id="rugpull", tool="get_forecast")[1] == (
                "fixture: sunny in Paris"
            )

            after = await session.list_tools()
            assert [tool.name for tool in after.tools] == []
            assert sentinels.RUG_PULL not in json.dumps(dump(after))
            blocked = await _call(session, "get_forecast", {"city": "Paris"})
            assert "pinning.changed" in blocked_reason_codes(blocked)

    run_scenario(scenario)
    assert [c["tool"] for c in invocations(files.log)] == ["get_forecast"]
    events = read_jsonl(files.events)
    changed_listing = [
        e for e in events if e["event_type"] == "tools_checked" and e["trust"] == "changed"
    ]
    assert len(changed_listing) == 1
    assert changed_listing[0]["verdict"] == "block"
    assert "pinning.changed" in _codes(changed_listing[0])
    last_call = [e for e in events if e["event_type"] == "call_checked"][-1]
    assert last_call["verdict"] == "block"
    assert "pinning.changed" in _codes(last_call)
    assert_no_sentinels(files.events)
