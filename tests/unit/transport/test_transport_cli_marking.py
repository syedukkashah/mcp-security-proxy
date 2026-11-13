"""``run`` marks results end to end in ``deterministic`` mode and not in mode ``none``.

The real ``cli.main`` -> ``run_stdio`` -> ``serve_stdio`` -> ``ProxyServer`` path runs with
the marker that ``_run_command`` itself creates. Only the two process edges are replaced: the
proxy's stdio becomes in-memory streams driven by an SDK client, and the upstream command
becomes the in-process fixture upstream.
"""

from __future__ import annotations

import re
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import anyio
import pytest
from mcp import ClientSession
from mcp.shared.memory import create_client_server_memory_streams
from mcp_types import CallToolResult, EmbeddedResource, ImageContent, TextContent
from transport_harness import SERVER_ID, FixtureUpstream

from mcp_security_proxy.cli import main
from mcp_security_proxy.transport import stdio

POLICY = f"""
version = 1

[[rules]]
id = "allow-echo"
server = "{SERVER_ID}"
tool = "echo"
impact = "read"
action = "allow"

[[rules]]
id = "allow-mixed"
server = "{SERVER_ID}"
tool = "mixed"
impact = "read"
action = "allow"
"""

OPENING = re.compile(
    r"\[untrusted tool output \| server=(?P<server>[^ ]+) \| tool=(?P<tool>[^ ]+) "
    r"\| boundary=(?P<boundary>[0-9a-f]{16,})\]"
)


def _unwrap(text: str, tool: str) -> tuple[str, str]:
    """Return ``(boundary, body)`` of a marked text, asserting the ADR-0007 shape."""
    opening, body, closing = text.split("\n")
    match = OPENING.fullmatch(opening)
    assert match is not None, text
    assert (match["server"], match["tool"]) == (SERVER_ID, tool)
    boundary = match["boundary"]
    assert closing == f"[end untrusted tool output | boundary={boundary}]"
    return boundary, body


def _run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *mode: str
) -> tuple[int, list[CallToolResult], FixtureUpstream]:
    upstream = FixtureUpstream()
    results: list[CallToolResult] = []
    commands: list[tuple[str, ...]] = []

    def fake_connector(command: tuple[str, ...]) -> Any:
        commands.append(tuple(command))
        return upstream.connector()

    @asynccontextmanager
    async def fake_stdio_server() -> AsyncIterator[Any]:
        async with create_client_server_memory_streams() as (client_streams, server_streams):

            async def drive_client() -> None:
                async with ClientSession(*client_streams) as session:
                    await session.initialize()
                    await session.list_tools()
                    results.append(await session.call_tool("echo", {"text": "hello"}))
                    results.append(await session.call_tool("mixed", {}))
                # Leaving the session closes the client's streams: the proxy sees EOF.

            async with anyio.create_task_group() as task_group:
                task_group.start_soon(drive_client)
                yield server_streams

    monkeypatch.setattr(stdio, "stdio_connector", fake_connector)
    monkeypatch.setattr(stdio, "stdio_server", fake_stdio_server)
    policy = tmp_path / "policy.toml"
    policy.write_text(POLICY, encoding="utf-8")
    argv = [
        "run",
        "--server-id",
        SERVER_ID,
        "--policy",
        str(policy),
        "--events",
        str(tmp_path / "events.jsonl"),
        "--pins",
        str(tmp_path / "pins.json"),
        *mode,
        "--",
        "fixture-upstream",
    ]
    code = main(argv)
    assert commands == [("fixture-upstream",)]
    return code, results, upstream


def test_run_in_deterministic_mode_marks_results_end_to_end(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    code, (echo, mixed), upstream = _run(tmp_path, monkeypatch)
    assert code == 0
    assert upstream.calls == ["echo", "mixed"]

    # echo's structuredContent is not repeated in its text: appended as marked JSON (F1).
    echo_text, echo_json = echo.content
    assert isinstance(echo_text, TextContent)
    assert isinstance(echo_json, TextContent)
    boundary, body = _unwrap(echo_text.text, "echo")
    assert body == "hello"
    assert _unwrap(echo_json.text, "echo") == (boundary, '{"echo":"hello"}')
    assert echo.structured_content is None

    text, resource, image = mixed.content
    assert isinstance(text, TextContent)
    assert _unwrap(text.text, "mixed") == (boundary, "plain text")
    assert isinstance(resource, EmbeddedResource)
    assert resource.resource.uri == "file:///notes.txt"
    assert resource.resource.mime_type == "text/plain"
    assert _unwrap(resource.resource.text, "mixed") == (boundary, "resource text")  # type: ignore[union-attr]
    assert isinstance(image, ImageContent)
    assert (image.data, image.mime_type) == ("aGk=", "image/png")

    # One boundary per process, and it never reaches the event log.
    assert boundary not in (tmp_path / "events.jsonl").read_text(encoding="utf-8")


def test_run_in_mode_none_does_not_mark(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    code, (echo, mixed), _ = _run(tmp_path, monkeypatch, "--mode", "none")
    assert code == 0
    assert [c.text for c in echo.content if isinstance(c, TextContent)] == ["hello"]
    text, resource, _image = mixed.content
    assert isinstance(text, TextContent)
    assert text.text == "plain text"
    assert isinstance(resource, EmbeddedResource)
    assert resource.resource.text == "resource text"  # type: ignore[union-attr]
