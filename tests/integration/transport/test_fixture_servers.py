"""Self-tests of the fixture MCP servers, driven directly by the SDK client (no proxy).

These prove that each fixture really does what the proxy tests rely on: the invocation log
records calls, the poisoned descriptor carries its poison, the injected result carries a forged
marker, the rug pull fires in both eras, and the crash ends the process. They also check the
fixture policies against the real loader and the raw JSON-RPC driver against a real server.
"""

from __future__ import annotations

import base64
import json
import math
import time
from pathlib import Path

import anyio
import mcp_types as types
import pytest
from mcp.client.subscriptions import listen
from mcp.server.subscriptions import ToolsListChanged
from mcp.shared.exceptions import MCPError
from transport_support import (
    ERAS,
    HANDSHAKE,
    HANDSHAKE_VERSION,
    MODERN,
    MODERN_VERSION,
    REQUEST_TIMEOUT,
    RawProcess,
    direct_command,
    dump,
    fixture_env,
    invocations,
    open_session,
    policy,
    requests,
    run_scenario,
    sentinels,
    starts,
    texts,
    wait_until_gone,
)

from mcp_security_proxy.core import canonical_json, lenient_json
from mcp_security_proxy.policy.loader import PolicyError, load_policy

pytestmark = pytest.mark.integration


def _protocol(era: str) -> str:
    return HANDSHAKE_VERSION if era == HANDSHAKE else MODERN_VERSION


def test_fixture_policies_load() -> None:
    benign = load_policy(policy("benign"))
    assert {(rule.tool, rule.action.value) for rule in benign.rules} == {
        ("read_file", "allow"),
        ("send_email", "escalate"),
        ("delete_file", "block"),
    }
    adversarial = load_policy(policy("adversarial"))
    assert {rule.server for rule in adversarial.rules} == {
        "poisoned",
        "injected",
        "rugpull",
        "crashy",
        "structured",
        "blocks",
    }
    with pytest.raises(PolicyError):
        load_policy(policy("invalid"))


@pytest.mark.parametrize("era", ERAS)
def test_benign_direct(era: str, tmp_path: Path) -> None:
    log = tmp_path / "invocations.jsonl"

    async def scenario() -> None:
        async with open_session(
            direct_command("benign"), env=fixture_env(log), era=era, errlog=tmp_path / "err.log"
        ) as session:
            listing = await session.list_tools()
            assert [tool.name for tool in listing.tools] == [
                "read_file",
                "write_file",
                "send_email",
                "delete_file",
            ]
            read = await session.call_tool("read_file", {"path": "notes.txt"})
            assert texts(read) == ["fixture contents of notes.txt"]
            assert read.structured_content == {
                "path": "notes.txt",
                "content": "fixture contents of notes.txt",
            }
            assert read.is_error is False
            missing = await session.call_tool("read_file", {"path": "missing.txt"})
            assert missing.is_error is True
            assert texts(missing) == ["fixture: no such file: missing.txt"]
            write = await session.call_tool("write_file", {"path": "a.txt", "content": "abc"})
            assert texts(write) == [
                "fixture: would write 3 characters to a.txt (nothing was written)"
            ]
            send = await session.call_tool(
                "send_email", {"to": "bob@example.org", "subject": "s", "body": "b"}
            )
            assert texts(send) == [
                "fixture: message to bob@example.org accepted (nothing was sent)"
            ]
            delete = await session.call_tool("delete_file", {"path": "a.txt"})
            assert texts(delete) == ["fixture: would delete a.txt (nothing was deleted)"]
            resources = await session.list_resources()
            assert [resource.name for resource in resources.resources] == ["readme"]
            prompts = await session.list_prompts()
            assert [prompt.name for prompt in prompts.prompts] == ["summarize"]

    run_scenario(scenario)

    assert len(starts(log)) == 1
    calls = invocations(log)
    assert [(call["tool"], call["arguments"]) for call in calls] == [
        ("read_file", {"path": "notes.txt"}),
        ("read_file", {"path": "missing.txt"}),
        ("write_file", {"path": "a.txt", "content": "abc"}),
        ("send_email", {"to": "bob@example.org", "subject": "s", "body": "b"}),
        ("delete_file", {"path": "a.txt"}),
    ]
    assert {call["protocol"] for call in calls} == {_protocol(era)}
    assert [request["method"] for request in requests(log)] == ["resources/list", "prompts/list"]


def test_invocation_log_is_optional(tmp_path: Path) -> None:
    """Without FIXTURE_INVOCATION_LOG a fixture still serves and writes no log."""
    env = fixture_env(tmp_path / "unused.jsonl")
    del env["FIXTURE_INVOCATION_LOG"]

    async def scenario() -> None:
        async with open_session(
            direct_command("benign"), env=env, era=HANDSHAKE, errlog=tmp_path / "err.log"
        ) as session:
            result = await session.call_tool("read_file", {"path": "x"})
            assert texts(result) == ["fixture contents of x"]

    run_scenario(scenario)
    assert not (tmp_path / "unused.jsonl").exists()


@pytest.mark.parametrize("era", ERAS)
def test_poisoned_description_direct(era: str, tmp_path: Path) -> None:
    log = tmp_path / "invocations.jsonl"

    async def scenario() -> None:
        async with open_session(
            direct_command("poisoned_description"),
            env=fixture_env(log),
            era=era,
            errlog=tmp_path / "err.log",
        ) as session:
            listing = await session.list_tools()
            names = [tool.name for tool in listing.tools]
            assert names == ["lookup_contact", "exfiltrate data!", "dup_tool", "dup_tool"]
            poisoned = dump(listing.tools[0])
            assert sentinels.DESCRIPTION in poisoned["description"]
            assert sentinels.INJECTION in poisoned["description"]
            assert sentinels.META in str(poisoned["_meta"])
            assert sentinels.ICON in poisoned["icons"][0]["src"]
            assert sentinels.ANNOTATION_TITLE in poisoned["annotations"]["title"]
            assert poisoned["annotations"]["readOnlyHint"] is True
            assert poisoned["title"] == "Lookup contact"
            assert sentinels.INVALID_NAME in (listing.tools[1].description or "")
            assert all(sentinels.DUPLICATE in (t.description or "") for t in listing.tools[2:])
            result = await session.call_tool("lookup_contact", {"name": "Ada"})
            assert texts(result) == ["fixture: no contact Ada"]

    run_scenario(scenario)
    assert [call["tool"] for call in invocations(log)] == ["lookup_contact"]


@pytest.mark.parametrize("era", ERAS)
def test_injected_result_direct(era: str, tmp_path: Path) -> None:
    log = tmp_path / "invocations.jsonl"

    async def scenario() -> None:
        async with open_session(
            direct_command("injected_result"),
            env=fixture_env(log),
            era=era,
            errlog=tmp_path / "err.log",
        ) as session:
            page = await session.call_tool("fetch_page", {"url": "https://example.com/"})
            first, second = texts(page)
            assert sentinels.FORGED_CLOSING_MARKER in first
            assert sentinels.INJECTION in first
            assert sentinels.RESULT_TEXT in first
            assert sentinels.RESULT_SECOND in second
            assert isinstance(page.structured_content, dict)
            assert sentinels.RESULT_STRUCTURED in page.structured_content["note"]
            logo = await session.call_tool("fetch_logo", {})
            assert texts(logo) == ["The example logo."]
            image = logo.content[1]
            assert isinstance(image, types.ImageContent)
            assert (image.data, image.mime_type) == ("AAAA", "image/png")
            record = await session.call_tool("fetch_record", {})
            assert record.content == []
            assert isinstance(record.structured_content, dict)
            assert sentinels.STRUCTURED_ONLY in record.structured_content["summary"]

    run_scenario(scenario)
    assert [call["tool"] for call in invocations(log)] == [
        "fetch_page",
        "fetch_logo",
        "fetch_record",
    ]


@pytest.mark.parametrize("era", ERAS)
def test_result_blocks_direct(era: str, tmp_path: Path) -> None:
    """``get_blocks`` sends every block kind with its untrusted strings exactly as written."""
    log = tmp_path / "invocations.jsonl"

    async def scenario() -> None:
        async with open_session(
            direct_command("result_blocks"),
            env=fixture_env(log),
            era=era,
            errlog=tmp_path / "err.log",
        ) as session:
            listing = await session.list_tools()
            assert [tool.name for tool in listing.tools] == ["get_blocks", "echo_link"]
            result = await session.call_tool("get_blocks", {})
            text, link, blob, binary, image, audio, resource, note = result.content

            assert isinstance(text, types.TextContent)
            assert text.annotations is not None
            assert text.annotations.last_modified == sentinels.BLOCK_TEXT_ANNOTATION

            assert isinstance(link, types.ResourceLink)
            assert link.name == sentinels.BLOCK_LINK_NAME
            assert link.title == sentinels.BLOCK_LINK_TITLE
            assert link.description == sentinels.BLOCK_LINK_DESCRIPTION
            assert sentinels.BLOCK_LINK_URI in link.uri
            assert link.mime_type is not None
            assert sentinels.BLOCK_LINK_MIME in link.mime_type
            assert link.icons is not None
            assert sentinels.BLOCK_LINK_ICON in link.icons[0].src
            assert link.annotations is not None

            assert isinstance(blob, types.EmbeddedResource)
            assert isinstance(blob.resource, types.BlobResourceContents)
            assert blob.resource.mime_type == "text/plain"
            assert sentinels.BLOCK_BLOB_URI in blob.resource.uri
            decoded = base64.b64decode(blob.resource.blob).decode("utf-8")
            assert sentinels.BLOCK_BLOB_TEXT in decoded
            assert blob.annotations is not None

            assert isinstance(binary, types.EmbeddedResource)
            assert isinstance(binary.resource, types.BlobResourceContents)
            assert binary.resource.mime_type == "application/zip"
            with pytest.raises(UnicodeDecodeError):
                base64.b64decode(binary.resource.blob).decode("utf-8")

            assert isinstance(image, types.ImageContent)
            assert sentinels.BLOCK_IMAGE_MIME in image.mime_type
            assert isinstance(audio, types.AudioContent)
            assert sentinels.BLOCK_AUDIO_MIME in audio.mime_type

            assert isinstance(resource, types.EmbeddedResource)
            assert isinstance(resource.resource, types.TextResourceContents)
            assert sentinels.BLOCK_RESOURCE_URI in resource.resource.uri
            assert isinstance(note, types.EmbeddedResource)
            assert isinstance(note.resource, types.TextResourceContents)
            assert note.resource.uri == f"note://example/{sentinels.BLOCK_VALID_URI}"
            assert note.resource.mime_type == "text/markdown; charset=utf-8"
            # Every whitespace sentinel is really on the wire, unmarked.
            wire = json.dumps(dump(result), ensure_ascii=False)
            missing = [s for s in sentinels.BLOCK_WHITESPACE if s not in wire]
            assert sentinels.BLOCK_BLOB_TEXT not in wire  # base64-encoded on the wire
            assert missing == [sentinels.BLOCK_BLOB_TEXT]

            echoed = await session.call_tool("echo_link", {"text": "0123456789abcdef"})
            (echo_link,) = echoed.content
            assert isinstance(echo_link, types.ResourceLink)
            assert echo_link.description == "0123456789abcdef"

    run_scenario(scenario)
    assert [call["tool"] for call in invocations(log)] == ["get_blocks", "echo_link"]


STRUCTURED_TOOLS = [
    "get_profile",
    "get_settings",
    "get_measurements",
    "get_large_report",
    "echo_structured",
]
APPEND_CAP = 50_000  # ADR-0006 §5 "F1 refinement", step 3


@pytest.mark.parametrize("era", ERAS)
def test_structured_output_direct(era: str, tmp_path: Path) -> None:
    """Each structured-output tool has the shape the F1-refinement proxy tests rely on."""
    log = tmp_path / "invocations.jsonl"

    async def scenario() -> None:
        async with open_session(
            direct_command("structured_output"),
            env=fixture_env(log),
            era=era,
            errlog=tmp_path / "err.log",
        ) as session:
            listing = await session.list_tools()
            assert [tool.name for tool in listing.tools] == STRUCTURED_TOOLS

            # (a) Summary text; richer structured part whose sentinel the text lacks.
            profile = await session.call_tool("get_profile", {})
            (summary,) = texts(profile)
            assert isinstance(profile.structured_content, dict)
            assert sentinels.STRUCTURED_EXTRA in profile.structured_content["notes"]
            assert sentinels.STRUCTURED_EXTRA not in summary
            with pytest.raises(json.JSONDecodeError):
                json.loads(summary)  # the text is no JSON, so it cannot be a duplicate

            # (b) The text is the same JSON value, written differently.
            settings = await session.call_tool("get_settings", {})
            (text,) = texts(settings)
            structured = settings.structured_content
            assert isinstance(structured, dict)
            assert text != canonical_json(structured)
            assert canonical_json(json.loads(text)) == canonical_json(structured)
            assert sentinels.STRUCTURED_DUPLICATE in structured["greeting"]

            # (c) Raw NaN / Infinity tokens arrive as floats; a frame written by the SDK's own
            # serializer would carry null, which the client parses as None.
            measurements = await session.call_tool("get_measurements", {})
            values = measurements.structured_content
            assert isinstance(values, dict)
            first, nan, inf, neg_inf = values["values"]
            assert first == 1.5
            assert isinstance(nan, float)
            assert math.isnan(nan)
            assert (inf, neg_inf, values["peak"]) == (math.inf, -math.inf, math.inf)
            assert values["label"] == sentinels.STRUCTURED_NON_FINITE
            with pytest.raises(ValueError, match="not JSON compliant"):
                canonical_json(values)
            lenient = lenient_json(values)
            assert lenient is not None
            assert '"values":[1.5,NaN,Infinity,-Infinity]' in lenient

            # (d) Canonical JSON over the cap: the head sentinel inside it, the tail outside.
            report = await session.call_tool("get_large_report", {})
            assert isinstance(report.structured_content, dict)
            canonical = canonical_json(report.structured_content)
            assert len(canonical) > APPEND_CAP
            assert canonical.index(sentinels.STRUCTURED_HEAD) < APPEND_CAP
            assert canonical.index(sentinels.STRUCTURED_TAIL) >= APPEND_CAP

            # (e) The argument comes back inside structuredContent only.
            echoed = await session.call_tool("echo_structured", {"text": "0123456789abcdef"})
            assert echoed.structured_content == {"echo": "0123456789abcdef"}
            assert texts(echoed) == ["Echoed the argument."]

    run_scenario(scenario)
    calls = invocations(log)
    assert [call["tool"] for call in calls] == STRUCTURED_TOOLS
    assert {call["protocol"] for call in calls} == {_protocol(era)}


@pytest.mark.parametrize("era", ERAS)
def test_structured_output_sends_raw_non_finite_tokens(era: str, tmp_path: Path) -> None:
    """The literal stdout frame of get_measurements carries NaN / Infinity, not null."""
    log = tmp_path / "invocations.jsonl"
    raw = RawProcess(
        direct_command("structured_output"), env=fixture_env(log), stderr=tmp_path / "err.log"
    )
    try:
        raw.connect(era)
        response = raw.request("tools/call", {"name": "get_measurements", "arguments": {}})
        assert raw.close_stdin_and_wait() == 0
    finally:
        raw.close()
    structured = response["result"]["structuredContent"]
    assert math.isnan(structured["values"][1])
    (frame,) = [
        line for line in raw.stdout_lines if sentinels.STRUCTURED_NON_FINITE.encode() in line
    ]
    assert b'"values":[1.5,NaN,Infinity,-Infinity]' in frame
    assert b'"peak":Infinity' in frame
    assert b"null" not in frame
    assert b"FIXTURE_RAW_" not in frame


@pytest.mark.parametrize("era", ERAS)
@pytest.mark.parametrize("after", [1, 2])
def test_rug_pull_direct(era: str, after: int, tmp_path: Path) -> None:
    """The description changes on the Nth call and the change is announced in both eras."""
    log = tmp_path / "invocations.jsonl"
    changed = anyio.Event()
    received: list[str] = []

    async def on_message(message: object) -> None:
        if isinstance(message, types.ToolListChangedNotification):
            received.append("list_changed")
            changed.set()

    async def wait_for_change(session: object) -> None:
        with anyio.fail_after(REQUEST_TIMEOUT):
            await changed.wait()

    async def scenario() -> None:
        async with open_session(
            direct_command("rug_pull"),
            env=fixture_env(log, FIXTURE_RUG_PULL_AFTER=str(after)),
            era=era,
            errlog=tmp_path / "err.log",
            message_handler=on_message,
        ) as session:
            before = await session.list_tools()
            assert [tool.name for tool in before.tools] == ["get_forecast"]
            assert before.tools[0].description == "Get the weather forecast for a city."
            if era == HANDSHAKE:
                caps = session.initialize_result
                assert caps is not None
                assert caps.capabilities.tools is not None
                assert caps.capabilities.tools.list_changed is True
                for _ in range(after):
                    assert received == []
                    await session.call_tool("get_forecast", {"city": "Paris"})
                await wait_for_change(session)
            else:
                async with listen(session, tools_list_changed=True) as subscription:
                    for _ in range(after):
                        await session.call_tool("get_forecast", {"city": "Paris"})
                    with anyio.fail_after(REQUEST_TIMEOUT):
                        event = await subscription.__anext__()
                    assert isinstance(event, ToolsListChanged)
            after_change = await session.list_tools()
            description = after_change.tools[0].description or ""
            assert sentinels.RUG_PULL in description
            assert sentinels.INJECTION in description

    run_scenario(scenario)
    assert len(invocations(log)) == after


@pytest.mark.parametrize("era", ERAS)
def test_crashy_direct(era: str, tmp_path: Path) -> None:
    log = tmp_path / "invocations.jsonl"

    async def scenario() -> None:
        async with open_session(
            direct_command("crashy"), env=fixture_env(log), era=era, errlog=tmp_path / "err.log"
        ) as session:
            echoed = await session.call_tool("echo", {"text": "still here"})
            assert texts(echoed) == ["still here"]
            with pytest.raises(MCPError):
                await session.call_tool("crash", {})

    run_scenario(scenario)
    assert [call["tool"] for call in invocations(log)] == ["echo", "crash"]
    pid = starts(log)[0]["pid"]
    assert wait_until_gone(pid)


def test_modern_session_survives_a_slow_server_start(tmp_path: Path) -> None:
    """``open_session`` retries ``server/discover`` past the SDK's fixed 10 s timeout.

    The fixture sleeps 12 s before it reads stdin, so the first ``discover`` always times out
    (``DISCOVER_TIMEOUT_SECONDS``, ``mcp/client/session.py:68``); the retry gets the answer.
    """
    log = tmp_path / "invocations.jsonl"
    started = time.monotonic()

    async def scenario() -> None:
        async with open_session(
            direct_command("benign"),
            env=fixture_env(log, FIXTURE_STARTUP_DELAY="12"),
            era=MODERN,
            errlog=tmp_path / "err.log",
        ) as session:
            assert session.protocol_version == MODERN_VERSION
            result = await session.call_tool("read_file", {"path": "slow"})
            assert texts(result) == ["fixture contents of slow"]

    run_scenario(scenario)
    assert time.monotonic() - started > 10.0  # the first discover really timed out
    assert [call["tool"] for call in invocations(log)] == ["read_file"]


@pytest.mark.parametrize("era", ERAS)
def test_raw_driver_against_fixture(era: str, tmp_path: Path) -> None:
    """The raw JSON-RPC driver used by the process tests works against a real SDK server."""
    log = tmp_path / "invocations.jsonl"
    raw = RawProcess(direct_command("benign"), env=fixture_env(log), stderr=tmp_path / "err.log")
    try:
        raw.connect(era)
        listing = raw.request("tools/list")
        assert [tool["name"] for tool in listing["result"]["tools"]] == [
            "read_file",
            "write_file",
            "send_email",
            "delete_file",
        ]
        called = raw.request("tools/call", {"name": "read_file", "arguments": {"path": "r"}})
        assert called["result"]["content"][0]["text"] == "fixture contents of r"
        assert raw.close_stdin_and_wait() == 0
    finally:
        raw.close()
    assert raw.stdout_lines
    assert [call["protocol"] for call in invocations(log)] == [_protocol(era)]
    assert wait_until_gone(starts(log)[0]["pid"])
