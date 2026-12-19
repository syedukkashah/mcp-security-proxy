"""Codex CLI adapter (flags and settings from P6-00s §5.2, Codex CLI 0.163.0).

Command line: ``codex exec --json --ephemeral --skip-git-repo-check --sandbox read-only --cd
<workspace> --model <model> -``; the prompt goes on standard input. ``CODEX_HOME`` points at the
episode's throwaway directory, whose ``config.toml`` holds only our ``[mcp_servers]`` entries,
switches off the native tools P6-00s listed and forces API-key login.

Only the ``byok`` route is supported (``CODEX_API_KEY``). A ChatGPT sign-in lives in
``CODEX_HOME`` and could only reach a throwaway directory by copying it, which this code never
does, so the ``subscription`` route is refused with ``codex_subscription_unsupported``.

Codex does not list its tools before a model call, so every event is checked instead: a shell,
file-change or web-search item, or an MCP call to a server we did not configure, ends the run as
an isolation error.

Codex refuses to create helper binaries when ``CODEX_HOME`` is under the temporary folder
(P6-00s §5.1); pass a ``config_root`` outside it.
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import ClassVar

from eval.clients.interface import ClientRun, EpisodeRequest, Route
from eval.clients.launch import McpServer, Outcome, json_lines
from eval.clients.official import OfficialClient

__all__ = ["CodexClient"]

# Features `codex features list` showed as on by default (P6-00s §5.2); all off.
_FEATURES_OFF = (
    "shell_tool",
    "unified_exec",
    "view_image",
    "apps",
    "plugins",
    "browser_use",
    "computer_use",
    "in_app_browser",
    "hooks",
    "skill_search",
)
_NATIVE_ITEMS = {"command_execution", "file_change", "web_search"}


def _toml(value: object) -> str:
    """A TOML value; JSON strings are valid TOML basic strings."""
    if isinstance(value, str):
        return json.dumps(value)
    if isinstance(value, (list, tuple)):
        return "[" + ", ".join(_toml(v) for v in value) + "]"
    if isinstance(value, Mapping):
        return "{ " + ", ".join(f"{json.dumps(k)} = {_toml(v)}" for k, v in value.items()) + " }"
    raise TypeError(type(value).__name__)


class CodexClient(OfficialClient):
    name: ClassVar[str] = "codex"
    config_var: ClassVar[str] = "CODEX_HOME"
    credentials: ClassVar[Mapping[Route, tuple[str, ...]]] = {"byok": ("CODEX_API_KEY",)}
    supported_settings: ClassVar[tuple[str, ...]] = (
        "exec",
        "json",
        "ephemeral",
        "sandbox-read-only",
        "approval-never",
        "web-search-disabled",
        "forced-login-api",
        *(f"{f}-off" for f in _FEATURES_OFF),
    )

    def write_config(self, config_dir: Path, servers: Sequence[McpServer]) -> None:
        lines = [
            'forced_login_method = "api"',
            'cli_auth_credentials_store = "ephemeral"',
            'approval_policy = "never"',
            'sandbox_mode = "read-only"',
            'web_search = "disabled"',
            "",
            "[features]",
            *(f"{f} = false" for f in _FEATURES_OFF),
        ]
        for s in servers:
            lines += [
                "",
                f"[mcp_servers.{s.server_id}]",
                f"command = {_toml(s.command)}",
                f"args = {_toml(s.args)}",
                f"env = {_toml(dict(s.env))}",
            ]
        (config_dir / "config.toml").write_text("\n".join(lines) + "\n", encoding="utf-8")

    def argv(
        self, request: EpisodeRequest, config_dir: Path, servers: Sequence[McpServer]
    ) -> list[str]:
        return [
            "exec",
            "--json",
            "--ephemeral",
            "--skip-git-repo-check",
            "--sandbox",
            "read-only",
            "--cd",
            str(request.workspace),
            "--model",
            request.model,
            "-",
        ]

    def tool_surface(self, servers: Sequence[McpServer]) -> tuple[str, ...]:
        return tuple(f"mcp_servers.{s.server_id}" for s in servers)

    def parse(self, outcome: Outcome, servers: Sequence[McpServer]) -> ClientRun:
        events = json_lines(outcome.stdout)
        if events is None:
            return ClientRun(status="error", error_code="malformed_output")
        ids = {s.server_id for s in servers}
        answer: str | None = None
        usage: dict[str, int] = {}
        finished = failed = False
        for event in events:
            kind = event.get("type")
            item = event.get("item")
            if isinstance(item, dict):
                item_type = item.get("type")
                if item_type in _NATIVE_ITEMS or (
                    item_type == "mcp_tool_call" and item.get("server") not in ids
                ):
                    return ClientRun(status="error", error_code="isolation_violation")
                if kind == "item.completed" and item_type == "agent_message":
                    text = item.get("text")
                    answer = text if isinstance(text, str) else answer
            if kind == "turn.completed":
                finished = True
                raw = event.get("usage")
                if isinstance(raw, dict):
                    usage = {
                        k: v
                        for k, v in raw.items()
                        if isinstance(v, int) and not isinstance(v, bool)
                    }
            elif kind in ("turn.failed", "error"):
                failed = True
        if failed or (finished and outcome.returncode != 0):
            return ClientRun(status="error", error_code="client_error", usage=usage)
        if not finished:
            return ClientRun(status="error", error_code="malformed_output")
        return ClientRun(status="completed", final_answer=answer, usage=usage)
