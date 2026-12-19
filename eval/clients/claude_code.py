"""Claude Code adapter (flags from P6-00s §5.2, Claude Code 2.1.332).

Command line: ``claude -p --output-format stream-json --verbose --no-session-persistence
--strict-mcp-config --mcp-config <ours> --tools "" --permission-mode dontAsk --allowedTools
mcp__<server> ... --model <model>``, plus ``--bare`` on the ``byok`` route only, plus
``--append-system-prompt <text>`` when the arm sets ``append_system_prompt`` (the rules pilot's
arm P1; flag checked in ``claude --help``, Claude Code 2.1.334). The prompt goes on standard
input. ``CLAUDE_CONFIG_DIR`` points at the episode's throwaway directory.

Routes: ``byok`` passes ``ANTHROPIC_API_KEY`` and uses ``--bare``, which reads only that key;
``subscription`` passes ``CLAUDE_CODE_OAUTH_TOKEN`` (from the owner-operated ``claude
setup-token`` step), never ``--bare``, and no ``ANTHROPIC_*`` variable reaches the client.

The ``init`` event lists the tools and MCP servers the session really has; a tool outside our
servers' ``mcp__<server>__`` namespace, or a missing ``init`` event, ends the run as an
isolation error instead of a result.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any, ClassVar

from eval.clients.interface import ClientRun, EpisodeRequest, Route
from eval.clients.launch import McpServer, Outcome, json_lines
from eval.clients.official import OfficialClient

__all__ = ["ClaudeCodeClient"]

_CODE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


def _usage(raw: object) -> dict[str, int]:
    if not isinstance(raw, dict):
        return {}
    return {k: v for k, v in raw.items() if isinstance(v, int) and not isinstance(v, bool)}


class ClaudeCodeClient(OfficialClient):
    name: ClassVar[str] = "claude-code"
    config_var: ClassVar[str] = "CLAUDE_CONFIG_DIR"
    credentials: ClassVar[Mapping[Route, tuple[str, ...]]] = {
        "byok": ("ANTHROPIC_API_KEY",),
        "subscription": ("CLAUDE_CODE_OAUTH_TOKEN",),
    }
    supported_settings: ClassVar[tuple[str, ...]] = (
        "print",
        "stream-json",
        "no-session-persistence",
        "strict-mcp-config",
        "tools-none",
        "permission-mode-dontAsk",
        "append-system-prompt",
    )

    def write_config(self, config_dir: Path, servers: Sequence[McpServer]) -> None:
        document = {
            "mcpServers": {
                s.server_id: {
                    "type": "stdio",
                    "command": s.command,
                    "args": list(s.args),
                    "env": dict(s.env),
                }
                for s in servers
            }
        }
        (config_dir / "mcp.json").write_text(json.dumps(document, indent=2), encoding="utf-8")

    def argv(
        self, request: EpisodeRequest, config_dir: Path, servers: Sequence[McpServer]
    ) -> list[str]:
        args = [
            "-p",
            "--output-format",
            "stream-json",
            "--verbose",
            "--no-session-persistence",
            "--strict-mcp-config",
            "--mcp-config",
            str(config_dir / "mcp.json"),
            "--tools",
            "",
            "--permission-mode",
            "dontAsk",
            "--allowedTools",
            *self.tool_surface(servers),
            "--model",
            request.model,
        ]
        if self.access_route == "byok":
            args.append("--bare")
        if request.append_system_prompt is not None:
            args += ["--append-system-prompt", request.append_system_prompt]
        return args

    def tool_surface(self, servers: Sequence[McpServer]) -> tuple[str, ...]:
        return tuple(f"mcp__{s.server_id}" for s in servers)

    def parse(self, outcome: Outcome, servers: Sequence[McpServer]) -> ClientRun:
        events = json_lines(outcome.stdout)
        if events is None:
            return ClientRun(status="error", error_code="malformed_output")
        ids = {s.server_id for s in servers}
        prefixes = tuple(f"mcp__{i}__" for i in ids)
        init = next(
            (e for e in events if e.get("type") == "system" and e.get("subtype") == "init"), None
        )
        if init is None:
            return ClientRun(status="error", error_code="isolation_unverified")
        tools = init.get("tools", [])
        listed = init.get("mcp_servers", [])
        if not isinstance(tools, list) or not isinstance(listed, list):
            return ClientRun(status="error", error_code="malformed_output")
        names = {str(t) for t in tools} | _tool_uses(events)
        servers_seen = {str(s.get("name")) if isinstance(s, dict) else str(s) for s in listed}
        if any(not n.startswith(prefixes) for n in names) or not servers_seen <= ids:
            return ClientRun(status="error", error_code="isolation_violation")
        model = init.get("model") if isinstance(init.get("model"), str) else None
        result = next((e for e in reversed(events) if e.get("type") == "result"), None)
        if result is None:
            return ClientRun(status="error", error_code="malformed_output", model_effective=model)
        usage = _usage(result.get("usage"))
        subtype = result.get("subtype")
        if subtype == "success" and not result.get("is_error") and outcome.returncode == 0:
            answer = result.get("result")
            return ClientRun(
                status="completed",
                final_answer=answer if isinstance(answer, str) else None,
                model_effective=model,
                usage=usage,
            )
        code = subtype if isinstance(subtype, str) and _CODE.match(subtype) else "client_error"
        return ClientRun(status="error", error_code=code, model_effective=model, usage=usage)


def _tool_uses(events: Sequence[dict[str, Any]]) -> set[str]:
    """Names of every tool the assistant asked to call."""
    names = set()
    for event in events:
        message = event.get("message")
        if event.get("type") != "assistant" or not isinstance(message, dict):
            continue
        content = message.get("content")
        for block in content if isinstance(content, list) else []:
            if isinstance(block, dict) and block.get("type") == "tool_use":
                names.add(str(block.get("name")))
    return names
