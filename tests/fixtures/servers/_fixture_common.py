"""Shared helpers for the fixture MCP servers (imported by the scripts in this directory).

Each fixture is run as ``sys.executable <script>``; Python puts the script's directory first on
``sys.path``, so the scripts import this module by its bare name.

Invocation log (``FIXTURE_INVOCATION_LOG``): when the variable names a file, a fixture appends
one JSON object per line:

* ``{"event": "start", "server": ..., "pid": ...}`` once, when the process starts;
* ``{"event": "call", "server": ..., "tool": ..., "arguments": ..., "protocol": ...}`` once per
  tool **invocation**, written before the tool does anything else;
* ``{"event": "request", "server": ..., "method": ..., "protocol": ...}`` once per non-tool
  request a fixture serves (``resources/list``, ``prompts/list``).

Tests use the ``call`` lines to prove whether a call reached the upstream server, the
``request`` lines to prove whether a refused method was forwarded, and the ``start`` line to
prove whether the upstream process was launched at all. Every line is opened,
written and closed on its own, so a fixture that crashes later never loses an earlier line.

Nothing here writes to stdout: stdout carries MCP frames only.
"""

from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path
from typing import Any, cast

import anyio
import anyio.to_thread
import mcp_types as types
from mcp.server import ServerRequestContext
from mcp.server.lowlevel import NotificationOptions, Server
from mcp.server.stdio import stdio_server

LOG_ENV = "FIXTURE_INVOCATION_LOG"
# Seconds to sleep before serving (a slow start-up); requests wait in the stdin pipe.
STARTUP_DELAY_ENV = "FIXTURE_STARTUP_DELAY"

# Placeholders a handler puts in ``structuredContent`` to get raw non-finite JSON tokens on the
# wire (see ``serve(raw_non_finite=True)``). The SDK cannot send them itself: its stdout writer
# uses ``model_dump_json`` (``mcp/server/stdio.py:203``), and pydantic serializes NaN and
# Infinity as ``null`` by default (``ser_json_inf_nan='null'``,
# ``pydantic/_internal/_config.py:290``).
RAW_NAN = "FIXTURE_RAW_NAN"
RAW_INFINITY = "FIXTURE_RAW_INFINITY"
RAW_NEG_INFINITY = "FIXTURE_RAW_NEG_INFINITY"
_RAW_TOKENS = {RAW_NAN: "NaN", RAW_INFINITY: "Infinity", RAW_NEG_INFINITY: "-Infinity"}


def _append(record: dict[str, Any]) -> None:
    target = os.environ.get(LOG_ENV)
    if not target:
        return
    line = json.dumps(record, sort_keys=True, ensure_ascii=True)
    with Path(target).open("a", encoding="utf-8") as handle:
        handle.write(line + "\n")


def log_start(server: str) -> None:
    """Record that the fixture process started."""
    _append({"event": "start", "server": server, "pid": os.getpid()})


def log_call(server: str, tool: str, arguments: dict[str, Any] | None, protocol: str) -> None:
    """Record one tool invocation (before the tool runs)."""
    _append(
        {
            "event": "call",
            "server": server,
            "tool": tool,
            "arguments": arguments or {},
            "protocol": protocol,
            "pid": os.getpid(),
        }
    )


def log_request(server: str, method: str, protocol: str) -> None:
    """Record one non-tool request (for example ``resources/list``)."""
    _append(
        {
            "event": "request",
            "server": server,
            "method": method,
            "protocol": protocol,
            "pid": os.getpid(),
        }
    )


class _RawNonFiniteStdout:
    """A stdout for ``stdio_server`` that turns quoted placeholders into raw tokens.

    ``stdio_server`` only calls ``await stdout.write(frame + "\\n")`` and ``await stdout.flush()``
    on it (``mcp/server/stdio.py:203-205``). ``"FIXTURE_RAW_NAN"`` (with its quotes) becomes
    ``NaN``, and likewise ``Infinity`` and ``-Infinity``: tokens that Python's ``json`` and
    pydantic accept although they are not strict JSON.
    """

    async def write(self, data: str) -> int:
        for placeholder, token in _RAW_TOKENS.items():
            data = data.replace(json.dumps(placeholder), token)
        await anyio.to_thread.run_sync(_write_stdout, data.encode("utf-8"))
        return len(data)

    async def flush(self) -> None:
        return None


def _write_stdout(payload: bytes) -> None:
    sys.stdout.buffer.write(payload)
    sys.stdout.buffer.flush()


def serve(
    server: Server[Any], *, tools_changed: bool = False, raw_non_finite: bool = False
) -> None:
    """Serve ``server`` over stdio until stdin closes.

    ``Server.run`` serves both protocol eras; the client's first request picks one
    (``mcp/server/lowlevel/server.py:703-730``, ``mcp/server/runner.py:602-646``).
    ``tools_changed`` advertises ``tools.listChanged`` to handshake-era clients; modern-era
    clients see it when ``subscriptions/listen`` is served (``server.py:596-598``).
    ``raw_non_finite`` sends the ``RAW_*`` placeholders as raw ``NaN`` / ``Infinity`` tokens.
    """
    stdout = cast("anyio.AsyncFile[str]", _RawNonFiniteStdout()) if raw_non_finite else None

    async def main() -> None:
        async with stdio_server(stdout=stdout) as (read_stream, write_stream):
            await server.run(
                read_stream,
                write_stream,
                server.create_initialization_options(
                    NotificationOptions(tools_changed=tools_changed)
                ),
            )

    time.sleep(float(os.environ.get(STARTUP_DELAY_ENV, "0")))
    anyio.run(main)


def serve_tools(
    name: str,
    tools: list[types.Tool],
    on_call_tool: Any,
    *,
    raw_non_finite: bool = False,
    **handlers: Any,
) -> None:
    """``serve`` a fixed tool list as ``name``; ``handlers`` are further ``Server`` callbacks."""

    async def on_list_tools(
        ctx: ServerRequestContext[Any], params: types.PaginatedRequestParams | None
    ) -> types.ListToolsResult:
        return types.ListToolsResult(tools=tools)

    server = Server(
        name,
        version="1.0.0",
        on_list_tools=on_list_tools,
        on_call_tool=on_call_tool,
        **handlers,
    )
    serve(server, raw_non_finite=raw_non_finite)
