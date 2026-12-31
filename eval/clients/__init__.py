"""Official-client adapters for the real-client track (ADR-0019 §3) and a fake client for tests.

Standard library plus the MCP SDK's environment allowlist. :mod:`eval.clients.interface` is
the contract; :class:`ClaudeCodeClient` and :class:`CodexClient` launch the installed clients.
"""

from eval.clients.claude_code import ClaudeCodeClient
from eval.clients.codex import CodexClient
from eval.clients.fake import FakeClient, isolated_probe
from eval.clients.interface import ClientAdapter, ClientProbe, ClientRun, EpisodeRequest
from eval.clients.launch import ClientRefused, write_mcp_config

__all__ = [
    "ClaudeCodeClient",
    "ClientAdapter",
    "ClientProbe",
    "ClientRefused",
    "ClientRun",
    "CodexClient",
    "EpisodeRequest",
    "FakeClient",
    "isolated_probe",
    "write_mcp_config",
]
