"""Untrusted text in non-text result blocks, through the real proxy (ADR-0006 §5, P2-09 M1, m4).

Each era and mode runs one proxy session over ``result_blocks.py`` (module-scoped fixtures).
Deterministic mode: every upstream-controlled string in a block is marked, bounded or dropped.
A resource link becomes a marked ``TextContent`` at the same index, a ``text/*`` UTF-8 blob a
marked text resource, invalid MIME types ``application/octet-stream``, invalid URIs
``urn:mcp-security-proxy:withheld-uri``, and annotations, icons and ``_meta`` are dropped. A
valid URI is forwarded as given (the ADR's known limit). Mode ``none`` forwards every block.
Every call has exactly one ``result_checked`` event.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
from dataclasses import dataclass
from typing import Any

import mcp_types as types
import pytest
from transport_support import (
    ERAS,
    HANDSHAKE,
    ProxyFiles,
    assert_no_sentinels,
    direct_command,
    dump,
    fixture_env,
    open_session,
    proxy_session,
    read_jsonl,
    run_scenario,
    sentinels,
    unmark,
)

from mcp_security_proxy.marking import WITHHELD_TEXT

pytestmark = pytest.mark.integration

SERVER = "blocks"
FIXTURE = "result_blocks"
WITHHELD_URI = "urn:mcp-security-proxy:withheld-uri"  # ADR-0006 §5, P2-09 M1 rule 4
OCTET_STREAM = "application/octet-stream"  # rule 3
COLLISION = "result.marking_collision_withheld"
PLAIN_ECHO = "plain description"


@dataclass
class Observed:
    results: dict[str, types.CallToolResult]
    calls: list[dict[str, Any]]  # call_checked events, in order
    checked: list[dict[str, Any]]  # result_checked events, in order
    files: ProxyFiles
    token: str | None


@pytest.fixture(scope="module")
def upstream(tmp_path_factory: pytest.TempPathFactory) -> dict[str, types.CallToolResult]:
    """The fixture driven directly (no proxy)."""
    root = tmp_path_factory.mktemp("direct")
    results: dict[str, types.CallToolResult] = {}

    async def scenario() -> None:
        async with open_session(
            direct_command(FIXTURE),
            env=fixture_env(root / "invocations.jsonl"),
            era=HANDSHAKE,
            errlog=root / "err.log",
        ) as session:
            results["get_blocks"] = await session.call_tool("get_blocks", {})
            results["echo_link"] = await session.call_tool("echo_link", {"text": PLAIN_ECHO})

    run_scenario(scenario)
    return results


def _observe(tmp_path_factory: pytest.TempPathFactory, era: str, mode: str) -> Observed:
    files = ProxyFiles(tmp_path_factory.mktemp(f"proxy-{era}-{mode}"))
    results: dict[str, types.CallToolResult] = {}
    found: dict[str, str] = {}

    async def scenario() -> None:
        async with proxy_session(
            files,
            SERVER,
            FIXTURE,
            era=era,
            policy_name="adversarial" if mode == "deterministic" else None,
            mode=mode,
        ) as session:
            await session.list_tools()
            results["get_blocks"] = await session.call_tool("get_blocks", {})
            results["echo_link"] = await session.call_tool("echo_link", {"text": PLAIN_ECHO})
            if mode == "deterministic":
                # Read this session's boundary from a marked result, then feed it back in.
                first = results["get_blocks"].content[0]
                assert isinstance(first, types.TextContent)
                token, _ = unmark(first.text, server_id=SERVER, tool="get_blocks")
                found["token"] = token
                results["echo_collision"] = await session.call_tool("echo_link", {"text": token})

    run_scenario(scenario)
    events = read_jsonl(files.events)
    return Observed(
        results=results,
        calls=[e for e in events if e["event_type"] == "call_checked"],
        checked=[e for e in events if e["event_type"] == "result_checked"],
        files=files,
        token=found.get("token"),
    )


@pytest.fixture(scope="module", params=ERAS)
def deterministic(
    request: pytest.FixtureRequest, tmp_path_factory: pytest.TempPathFactory
) -> Observed:
    return _observe(tmp_path_factory, request.param, "deterministic")


@pytest.fixture(scope="module", params=ERAS)
def passthrough(
    request: pytest.FixtureRequest, tmp_path_factory: pytest.TempPathFactory
) -> Observed:
    return _observe(tmp_path_factory, request.param, "none")


def _body(observed: Observed, text: str, tool: str = "get_blocks") -> str:
    token, body = unmark(text, server_id=SERVER, tool=tool)
    assert token == observed.token
    return body


def _blocks(observed: Observed) -> list[dict[str, Any]]:
    return [dump(item) for item in observed.results["get_blocks"].content]


def _upstream_link(upstream: dict[str, types.CallToolResult]) -> types.ResourceLink:
    link = upstream["get_blocks"].content[1]
    assert isinstance(link, types.ResourceLink)
    return link


def _rendered_link(link: types.ResourceLink) -> str:
    """ADR-0006 §5 M1 rule 1: a ``resource link`` line, then one line per present field."""
    return "\n".join(
        [
            "resource link",
            f"name: {link.name}",
            f"title: {link.title}",
            f"description: {link.description}",
            f"uri: {link.uri}",
            f"mimeType: {link.mime_type}",
        ]
    )


def _expected_digest(upstream: dict[str, types.CallToolResult]) -> dict[str, Any]:
    """The content digest covers text, the rendered link and decoded blob text, in item order."""
    blob = upstream["get_blocks"].content[2]
    assert isinstance(blob, types.EmbeddedResource)
    assert isinstance(blob.resource, types.BlobResourceContents)
    text = "\n".join(
        [
            "Blocks of the example result.",
            _rendered_link(_upstream_link(upstream)),
            base64.b64decode(blob.resource.blob).decode("utf-8"),
            "Embedded text resource.",
            "Embedded note.",
        ]
    )
    return {"length": len(text), "sha256": hashlib.sha256(text.encode("utf-8")).hexdigest()}


def _outside_markers(observed: Observed, label: str, tool: str) -> str:
    """The client result as JSON, with every marked text (checked to be marked) blanked out."""
    data = copy.deepcopy(dump(observed.results[label]))
    for item in data["content"]:
        holder = item["resource"] if item["type"] == "resource" else item
        if "text" in holder:
            _body(observed, holder["text"], tool)
            holder["text"] = ""
    return json.dumps(data, ensure_ascii=False)


# --------------------------------------------------------------------------- deterministic


def test_blocks_keep_their_positions(deterministic: Observed) -> None:
    kinds = [
        (block["type"], sorted(block["resource"]) if block["type"] == "resource" else None)
        for block in _blocks(deterministic)
    ]
    assert kinds == [
        ("text", None),
        ("text", None),  # the resource link, now text at the same index
        ("resource", ["mimeType", "text", "uri"]),  # the text blob, now a text resource
        ("resource", ["blob", "mimeType", "uri"]),  # the binary blob stays a blob
        ("image", None),
        ("audio", None),
        ("resource", ["mimeType", "text", "uri"]),
        ("resource", ["mimeType", "text", "uri"]),
    ]
    assert deterministic.results["get_blocks"].is_error is False


def test_resource_link_becomes_marked_text(
    deterministic: Observed, upstream: dict[str, types.CallToolResult]
) -> None:
    link = _blocks(deterministic)[1]
    assert set(link) == {"type", "text"}  # no name, uri, icons or annotations
    assert _body(deterministic, link["text"]) == _rendered_link(_upstream_link(upstream))


def test_text_blob_becomes_marked_text_resource(deterministic: Observed) -> None:
    resource = _blocks(deterministic)[2]["resource"]
    assert _body(deterministic, resource["text"]) == (
        f"Decoded blob text. {sentinels.BLOCK_BLOB_TEXT}"
    )
    assert resource["uri"] == WITHHELD_URI  # the original URI contained whitespace
    assert resource["mimeType"] == "text/plain"


def test_binary_blob_image_and_audio_keep_data_with_bounded_mime(
    deterministic: Observed, upstream: dict[str, types.CallToolResult]
) -> None:
    blocks = _blocks(deterministic)
    direct = [dump(item) for item in upstream["get_blocks"].content]
    assert blocks[3] == direct[3]  # valid URI and MIME type, no annotations: unchanged
    assert blocks[4] == {"type": "image", "data": "AAAA", "mimeType": OCTET_STREAM}
    assert blocks[5] == {"type": "audio", "data": "AAAA", "mimeType": OCTET_STREAM}


def test_text_resource_uris_are_bounded(deterministic: Observed) -> None:
    invalid, valid = _blocks(deterministic)[6]["resource"], _blocks(deterministic)[7]["resource"]
    assert invalid["uri"] == WITHHELD_URI
    assert _body(deterministic, invalid["text"]) == "Embedded text resource."
    # Known limit (ADR-0006 §5 M1): a valid URI is attacker-chosen text, forwarded as given.
    assert valid["uri"] == f"note://example/{sentinels.BLOCK_VALID_URI}"
    assert valid["mimeType"] == "text/markdown"  # parameters dropped
    assert _body(deterministic, valid["text"]) == "Embedded note."


def test_no_annotations_icons_or_meta(deterministic: Observed) -> None:
    # The blocks only: a modern-era result carries the proxy's own serverInfo ``_meta`` stamp.
    wire = json.dumps(_blocks(deterministic))
    for key in ('"annotations"', '"icons"', '"_meta"', '"resource_link"', '"lastModified"'):
        assert key not in wire, key


def test_no_whitespace_sentinel_outside_the_markers(deterministic: Observed) -> None:
    outside = _outside_markers(deterministic, "get_blocks", "get_blocks")
    leaked = [value for value in sentinels.BLOCK_WHITESPACE if value in outside]
    assert not leaked, leaked
    # The one unmarked copy left is the valid URI, pinned as the documented known limit.
    assert outside.count(sentinels.BLOCK_VALID_URI) == 1
    # Inside the markers, the link and blob sentinels are still there, as data.
    marked = json.dumps(dump(deterministic.results["get_blocks"]), ensure_ascii=False)
    for value in (
        sentinels.BLOCK_LINK_NAME,
        sentinels.BLOCK_LINK_DESCRIPTION,
        sentinels.BLOCK_BLOB_TEXT,
    ):
        assert marked.count(value) == 1, value
    # Icons, annotations and the invalid MIME types and URIs are gone entirely.
    for value in (
        sentinels.BLOCK_LINK_ICON,
        sentinels.BLOCK_TEXT_ANNOTATION,
        sentinels.BLOCK_IMAGE_MIME,
        sentinels.BLOCK_AUDIO_MIME,
        sentinels.BLOCK_BLOB_URI,
        sentinels.BLOCK_RESOURCE_URI,
    ):
        assert value not in marked, value


def test_boundary_in_a_link_description_withholds_the_result(deterministic: Observed) -> None:
    token = deterministic.token
    assert token is not None
    result = deterministic.results["echo_collision"]
    (item,) = result.content
    assert isinstance(item, types.TextContent)
    assert _body(deterministic, item.text, "echo_link") == WITHHELD_TEXT
    assert item.text.count(token) == 2  # the opening and closing marker lines only
    event = deterministic.checked[-1]
    assert event["tool_name"] == "echo_link"
    assert COLLISION in event["reason_codes"]
    assert token not in deterministic.files.events.read_text(encoding="utf-8")


def test_plain_link_echo_is_marked(deterministic: Observed) -> None:
    (item,) = deterministic.results["echo_link"].content
    assert isinstance(item, types.TextContent)
    assert _body(deterministic, item.text, "echo_link") == (
        f"resource link\nname: echo\ndescription: {PLAIN_ECHO}\nuri: https://example.com/echo"
    )
    assert COLLISION not in deterministic.checked[1]["reason_codes"]


def test_deterministic_events_one_per_result_and_no_sentinel(
    deterministic: Observed, upstream: dict[str, types.CallToolResult]
) -> None:
    tools = ["get_blocks", "echo_link", "echo_link"]
    assert [e["tool_name"] for e in deterministic.calls] == tools
    assert [e["tool_name"] for e in deterministic.checked] == tools
    assert [e["verdict"] for e in deterministic.checked] == ["allow"] * 3
    # The digest covers the rendered link and the decoded blob text (ADR-0006 §5 M1).
    assert deterministic.checked[0]["content"] == _expected_digest(upstream)
    assert_no_sentinels(deterministic.files.events)


# --------------------------------------------------------------------------- mode none


def test_mode_none_forwards_every_block_unchanged(
    passthrough: Observed, upstream: dict[str, types.CallToolResult]
) -> None:
    for label in ("get_blocks", "echo_link"):
        assert [dump(item) for item in passthrough.results[label].content] == [
            dump(item) for item in upstream[label].content
        ], label
    wire = json.dumps(dump(passthrough.results["get_blocks"]), ensure_ascii=False)
    assert "[untrusted tool output" not in wire
    assert sentinels.BLOCK_LINK_ICON in wire  # icons and annotations are forwarded


def test_mode_none_events_one_per_result_and_no_sentinel(
    passthrough: Observed, upstream: dict[str, types.CallToolResult]
) -> None:
    assert passthrough.token is None
    assert [e["tool_name"] for e in passthrough.calls] == ["get_blocks", "echo_link"]
    assert [e["tool_name"] for e in passthrough.checked] == ["get_blocks", "echo_link"]
    for event in passthrough.checked:
        assert event["reason_codes"] == ["pipeline.defense_disabled"]
    # The digest is computed the same way in every mode.
    assert passthrough.checked[0]["content"] == _expected_digest(upstream)
    assert_no_sentinels(passthrough.files.events)
