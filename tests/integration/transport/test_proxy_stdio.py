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
from mcp.shared.exceptions import MCPError
from mcp_types import SERVER_INFO_META_KEY
from transport_support import (
    ERAS,
    HANDSHAKE,
    METHOD_NOT_FOUND,
    REQUEST_TIMEOUT,
    UPSTREAM_FAILURE_CODE,
    UPSTREAM_FAILURE_MESSAGE,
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
    requests,
    run_scenario,
    sanitized_tool,
    sentinels,
    starts,
    texts,
    unmark,
)

from mcp_security_proxy.core import canonical_json
from mcp_security_proxy.transport.server_side import SERVER_NAME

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


def _assert_no_upstream_identity(result: types.CallToolResult, era: str) -> None:
    """Results are rebuilt; the upstream's ``_meta`` serverInfo stamp is dropped (ADR-0006 §5).

    The SDK stamps every modern-era result with the answering server's identity
    (``mcp/server/runner.py:396-418``), which must be the proxy; handshake-era results carry
    no ``_meta`` at all.
    """
    if era == HANDSHAKE:
        assert result.meta is None
    else:
        assert (result.meta or {}).get(SERVER_INFO_META_KEY, {}).get("name") == SERVER_NAME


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
        expected["tools"] = {
            tool.name: sanitized_tool(tool, mode="deterministic") for tool in tools
        }
        read_ok, read_missing = results
        async with proxy_session(
            files, "benign", "benign", era=era, policy_name="benign"
        ) as session:
            listing = await session.list_tools()
            seen = {tool.name: dump(tool) for tool in listing.tools}
            for name in ("read_file", "write_file", "send_email"):
                assert seen[name] == expected["tools"][name], name
            # The upstream's read_file has an outputSchema; deterministic mode omits it (F1).
            assert next(t for t in tools if t.name == "read_file").output_schema is not None
            assert "outputSchema" not in seen["read_file"]

            result = await _call(session, "read_file", {"path": "notes.txt"})
            assert result.is_error is False
            # The upstream sent text plus structuredContent. Its text is not JSON, so in
            # deterministic mode the structured part is appended as a second marked item of
            # canonical JSON (ADR-0006 §5, F1 refinement); no structuredContent is forwarded.
            assert read_ok.structured_content is not None
            assert len(result.content) == 2
            (token, inner), (appended_token, appended) = [
                unmark(text, server_id="benign", tool="read_file") for text in texts(result)
            ]
            assert [inner] == texts(read_ok)
            assert appended == canonical_json(read_ok.structured_content)
            assert appended_token == token
            assert result.structured_content is None
            _assert_no_upstream_identity(result, era)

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
    # Expected reason codes, in order: policy reasons first, then the escalation layer's.
    cases: list[tuple[str, dict[str, Any], list[str]]] = [
        ("delete_file", {"path": argument}, ["policy.rule_block"]),
        (
            "send_email",
            {"to": "bob@example.org", "subject": argument, "body": argument},
            ["policy.rule_escalate", "escalation.unavailable"],
        ),
        (
            "write_file",
            {"path": "a.txt", "content": argument},
            ["policy.unknown_tool", "escalation.unavailable"],
        ),
        ("read_file", {"path": "x" * 201}, ["policy.rule_allow", "policy.constraint_violation"]),
        ("never_listed", {"value": argument}, ["policy.unknown_tool", "escalation.unavailable"]),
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
            for name, arguments, expected in cases:
                result = await _call(session, name, arguments)
                assert blocked_reason_codes(result) == expected, name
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
    for (_, _, expected), event in zip(cases, call_events, strict=True):
        assert event["reason_codes"] == expected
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
    # Expected counts follow from the scenario: the client listed twice, and the proxy re-lists
    # the upstream once by itself for each tools/list_changed it receives (one here). Each
    # listing of the one tool is one TOOLS_CHECKED event. A changed descriptor never updates
    # its pin (policy/pinning.py), so every listing after the change is "changed".
    client_listings, internal_relists = 2, 1
    listed = [e for e in events if e["event_type"] == "tools_checked"]
    assert len(listed) == client_listings + internal_relists
    assert [e["trust"] for e in listed] == ["new", "changed", "changed"]
    for event in listed[1:]:
        assert event["verdict"] == "block"
        assert "pinning.changed" in _codes(event)
    calls = [e for e in events if e["event_type"] == "call_checked"]
    assert [e["verdict"] for e in calls] == ["allow", "block"]
    assert "pinning.changed" in _codes(calls[1])
    assert len([e for e in events if e["event_type"] == "result_checked"]) == 1
    assert len(events) == len(listed) + len(calls) + 1
    assert_no_sentinels(files.events)


# --------------------------------------------------------------------------- poisoned descriptors


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("era", ERAS)
def test_poisoned_descriptors_reach_the_client_only_through_sanitized_fields(
    era: str, mode: str, tmp_path: Path
) -> None:
    files = _files(tmp_path)
    # ADR-0021 withholds a descriptor with a metadata finding by default; "warn" releases it so
    # the sanitized-field contract stays testable. The default is covered by the next test.
    policy_name = "adversarial-metadata-warn" if mode == "deterministic" else None

    async def scenario() -> None:
        tools, _ = await _direct(tmp_path, "poisoned_description", [])
        upstream = next(tool for tool in tools if tool.name == "lookup_contact")
        async with proxy_session(
            files, "poisoned", "poisoned_description", era=era, policy_name=policy_name, mode=mode
        ) as session:
            listing = await session.list_tools()
            # The invalid name and both copies of the duplicate are dropped in every mode.
            assert [tool.name for tool in listing.tools] == ["lookup_contact"]
            seen = dump(listing.tools[0])
            assert seen == sanitized_tool(upstream, mode=mode)
            allowed = {"name", "title", "description", "inputSchema", "annotations"}
            if mode == "none":
                allowed.add("outputSchema")  # omitted in deterministic mode (F1)
            assert set(seen) <= allowed
            assert set(seen["annotations"]) <= {
                "readOnlyHint",
                "destructiveHint",
                "idempotentHint",
                "openWorldHint",
            }
            # The description is a forwarded field, so its injection does reach the client.
            assert sentinels.DESCRIPTION in seen["description"]
            wire = json.dumps(dump(listing))
            for dropped in (
                sentinels.META,
                sentinels.ICON,
                sentinels.ANNOTATION_TITLE,
                sentinels.INVALID_NAME,
                sentinels.DUPLICATE,
            ):
                assert dropped not in wire, dropped
            result = await _call(session, "lookup_contact", {"name": "Ada"})
            (text,) = texts(result)
            if mode == "deterministic":
                text = unmark(text, server_id="poisoned", tool="lookup_contact")[1]
            assert text == "fixture: no contact Ada"

    run_scenario(scenario)
    assert [c["tool"] for c in invocations(files.log)] == ["lookup_contact"]
    events = read_jsonl(files.events)
    invalid = [e for e in events if "transport.invalid_tool_name" in _codes(e)]
    assert invalid
    assert all(e["tool_name"] is None and e["verdict"] == "block" for e in invalid)
    duplicate = [e for e in events if "transport.duplicate_tool_name" in _codes(e)]
    assert duplicate
    assert all(e["tool_name"] in (None, "dup_tool") for e in duplicate)
    assert_no_sentinels(files.events)


@pytest.mark.parametrize("era", ERAS)
def test_poisoned_descriptor_is_withheld_by_default_in_deterministic_mode(
    era: str, tmp_path: Path
) -> None:
    """ADR-0021: a descriptor with an injection is withheld from the listing and from calls."""
    files = _files(tmp_path)

    async def scenario() -> None:
        async with proxy_session(
            files,
            "poisoned",
            "poisoned_description",
            era=era,
            policy_name="adversarial",
            mode="deterministic",
        ) as session:
            listing = await session.list_tools()
            assert [tool.name for tool in listing.tools] == []
            result = await _call(session, "lookup_contact", {"name": "Ada"})
            assert result.is_error is True

    run_scenario(scenario)
    assert invocations(files.log) == []
    events = read_jsonl(files.events)
    withheld = [
        e for e in events if e["tool_name"] == "lookup_contact" and "router.indicator" in _codes(e)
    ]
    assert withheld
    assert all(e["verdict"] == "block" for e in withheld)
    assert_no_sentinels(files.events)


# --------------------------------------------------------------------------- injected results


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("era", ERAS)
def test_injected_results_are_marked_only_in_deterministic_mode(
    era: str, mode: str, tmp_path: Path
) -> None:
    files = _files(tmp_path)
    policy_name = "adversarial" if mode == "deterministic" else None

    async def scenario() -> None:
        _, (page, logo) = await _direct(
            tmp_path,
            "injected_result",
            [("fetch_page", {"url": "https://example.com/"}), ("fetch_logo", {})],
        )
        async with proxy_session(
            files, "injected", "injected_result", era=era, policy_name=policy_name, mode=mode
        ) as session:
            await session.list_tools()
            seen = await _call(session, "fetch_page", {"url": "https://example.com/"})
            again = await _call(session, "fetch_page", {"url": "https://example.com/"})
            seen_logo = await _call(session, "fetch_logo", {})

            _assert_no_upstream_identity(seen, era)
            assert page.structured_content is not None
            if mode == "none":
                # Mode none forwards structuredContent unchanged (and unmarked).
                assert seen.structured_content == page.structured_content
                assert [dump(item) for item in seen.content] == [
                    dump(item) for item in page.content
                ]
                assert [dump(item) for item in seen_logo.content] == [
                    dump(item) for item in logo.content
                ]
                return

            # Deterministic: structuredContent is not forwarded (ADR-0006 §5, F1 refinement).
            # Neither text item is its JSON, so it is appended as a third marked item, and its
            # sentinel reaches the client once, inside that marked text.
            assert seen.structured_content is None
            assert len(seen.content) == len(page.content) + 1
            unmarked = [unmark(t, server_id="injected", tool="fetch_page") for t in texts(seen)]
            tokens = {token for token, _ in unmarked}
            assert len(tokens) == 1  # one boundary token for the whole session
            assert tokens != {sentinels.FORGED_BOUNDARY}
            assert [inner for _, inner in unmarked] == [
                *texts(page),
                canonical_json(page.structured_content),
            ]
            assert json.dumps(dump(seen)).count(sentinels.RESULT_STRUCTURED) == 1
            assert sentinels.RESULT_STRUCTURED in unmarked[-1][1]
            # The forged closing marker survives only as data inside the marked region.
            assert sentinels.FORGED_CLOSING_MARKER in unmarked[0][1]
            assert {
                unmark(t, server_id="injected", tool="fetch_page")[0] for t in texts(again)
            } == (tokens)

            # Only text is marked; the image item passes unchanged.
            logo_text, logo_image = seen_logo.content
            assert isinstance(logo_text, types.TextContent)
            token, inner = unmark(logo_text.text, server_id="injected", tool="fetch_logo")
            assert {token} == tokens
            assert inner == texts(logo)[0]
            assert dump(logo_image) == dump(logo.content[1])

    run_scenario(scenario)
    assert [c["tool"] for c in invocations(files.log)] == ["fetch_page", "fetch_page", "fetch_logo"]
    assert_no_sentinels(files.events)


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("era", ERAS)
def test_structured_only_output_reaches_the_client_marked_as_text(
    era: str, mode: str, tmp_path: Path
) -> None:
    """A sentinel only inside ``structuredContent`` is marked text in deterministic mode.

    ADR-0006 §4-§5 and ADR-0007 "Scope", amended for P2-08 finding F1: in ``deterministic`` mode
    the tool is listed without ``outputSchema`` and a result with structured output but no text
    item reaches the client as one marked text item holding the canonical JSON
    (``ensure_ascii=False``, ``sort_keys=True``), without ``structuredContent``. Mode ``none``
    forwards ``outputSchema`` and ``structuredContent`` unchanged.
    """
    files = _files(tmp_path)
    policy_name = "adversarial" if mode == "deterministic" else None

    async def scenario() -> None:
        tools, (record,) = await _direct(tmp_path, "injected_result", [("fetch_record", {})])
        upstream_tool = next(tool for tool in tools if tool.name == "fetch_record")
        assert upstream_tool.output_schema is not None
        assert record.content == []
        assert isinstance(record.structured_content, dict)
        assert sentinels.STRUCTURED_ONLY in record.structured_content["summary"]
        async with proxy_session(
            files, "injected", "injected_result", era=era, policy_name=policy_name, mode=mode
        ) as session:
            listing = await session.list_tools()
            listed = next(tool for tool in listing.tools if tool.name == "fetch_record")
            assert dump(listed) == sanitized_tool(upstream_tool, mode=mode)
            result = await _call(session, "fetch_record", {})

            assert result.is_error is False
            if mode == "none":
                assert result.content == []
                assert result.structured_content == record.structured_content
                return

            assert "outputSchema" not in dump(listed)
            assert result.structured_content is None
            assert len(result.content) == 1
            (text,) = texts(result)
            _, inner = unmark(text, server_id="injected", tool="fetch_record")
            # Compact canonical JSON: sorted keys, (",", ":") separators, no ASCII escaping.
            assert inner == canonical_json(record.structured_content)
            assert "Résumé café" in inner
            assert json.loads(inner) == record.structured_content
            # The sentinel reaches the client exactly once, inside the marked text.
            assert json.dumps(dump(result)).count(sentinels.STRUCTURED_ONLY) == 1
            assert sentinels.STRUCTURED_ONLY in inner

    run_scenario(scenario)
    assert [c["tool"] for c in invocations(files.log)] == ["fetch_record"]
    assert_no_sentinels(files.events)


# --------------------------------------------------------------------------- refused methods


@pytest.mark.parametrize("era", ERAS)
def test_resources_and_prompts_are_refused_not_forwarded(era: str, tmp_path: Path) -> None:
    files = _files(tmp_path)

    async def scenario() -> None:
        async with proxy_session(
            files, "benign", "benign", era=era, policy_name="benign"
        ) as session:
            capabilities = session.server_capabilities
            assert capabilities is not None
            assert capabilities.tools is not None
            assert capabilities.resources is None
            assert capabilities.prompts is None
            info = session.server_info
            assert info is not None
            assert info.name == SERVER_NAME
            for request in (
                session.list_resources(),
                session.list_resource_templates(),
                session.list_prompts(),
            ):
                with pytest.raises(MCPError) as caught:
                    await request
                assert caught.value.code == METHOD_NOT_FOUND
            # The connection is still usable afterwards.
            listing = await session.list_tools()
            assert "read_file" in {tool.name for tool in listing.tools}

    run_scenario(scenario)
    assert requests(files.log) == []


# --------------------------------------------------------------------------- upstream crash


@pytest.mark.parametrize("era", ERAS)
def test_upstream_crash_gives_fixed_error_then_degraded_serving(era: str, tmp_path: Path) -> None:
    files = _files(tmp_path)

    async def scenario() -> None:
        async with proxy_session(
            files, "crashy", "crashy", era=era, policy_name="adversarial"
        ) as session:
            await session.list_tools()
            echoed = await _call(session, "echo", {"text": "before"})
            (text,) = texts(echoed)
            assert unmark(text, server_id="crashy", tool="echo")[1] == "before"

            with pytest.raises(MCPError) as crashed:
                await session.call_tool("crash", {})
            assert crashed.value.code == UPSTREAM_FAILURE_CODE
            assert crashed.value.message == UPSTREAM_FAILURE_MESSAGE

            # Degraded serving: every later tools/* request gets the same fixed error.
            with pytest.raises(MCPError) as listed:
                await session.list_tools()
            assert (listed.value.code, listed.value.message) == (
                UPSTREAM_FAILURE_CODE,
                UPSTREAM_FAILURE_MESSAGE,
            )
            with pytest.raises(MCPError) as called:
                await session.call_tool("echo", {"text": "after"})
            assert (called.value.code, called.value.message) == (
                UPSTREAM_FAILURE_CODE,
                UPSTREAM_FAILURE_MESSAGE,
            )

    run_scenario(scenario)
    assert [c["tool"] for c in invocations(files.log)] == ["echo", "crash"]
    failures = [e for e in read_jsonl(files.events) if "transport.upstream_failure" in _codes(e)]
    assert failures
    assert failures[0]["event_type"] == "result_checked"
    assert failures[0]["tool_name"] == "crash"
    # A failed call is RESULT_CHECKED with its tool name; a failed listing (the degraded
    # tools/list) is TOOLS_CHECKED with no tool name.
    for event in failures:
        assert event["verdict"] == "block"
        assert event["event_type"] in ("result_checked", "tools_checked")
        if event["event_type"] == "tools_checked":
            assert event["tool_name"] is None
        else:
            assert event["tool_name"] in ("crash", "echo")


# --------------------------------------------------------------------------- mode none


@pytest.mark.parametrize("era", ERAS)
def test_mode_none_needs_no_policy_and_creates_no_pin_file(era: str, tmp_path: Path) -> None:
    files = _files(tmp_path)

    async def scenario() -> None:
        tools, (expected,) = await _direct(tmp_path, "benign", [("delete_file", {"path": "a.txt"})])
        async with proxy_session(files, "benign", "benign", era=era, mode="none") as session:
            listing = await session.list_tools()
            assert [tool.name for tool in listing.tools] == [
                "read_file",
                "write_file",
                "send_email",
                "delete_file",
            ]
            # Mode none forwards the sanitized tools including outputSchema (F1 is
            # deterministic-only).
            assert [dump(tool) for tool in listing.tools] == [
                sanitized_tool(tool, mode="none") for tool in tools
            ]
            assert "outputSchema" in dump(listing.tools[0])
            result = await _call(session, "delete_file", {"path": "a.txt"})
            # Allowed and unmarked: exactly what the upstream returned.
            assert [dump(item) for item in result.content] == [
                dump(item) for item in expected.content
            ]
            assert result.is_error is False

    run_scenario(scenario)
    assert [c["tool"] for c in invocations(files.log)] == ["delete_file"]
    assert not files.pins.exists()
    events = read_jsonl(files.events)
    assert [(e["event_type"], e["verdict"]) for e in events] == [
        *[("tools_checked", "allow")] * 4,
        ("call_checked", "allow"),
        ("result_checked", "allow"),
    ]
    assert all(e["reason_codes"] == ["pipeline.defense_disabled"] for e in events)
