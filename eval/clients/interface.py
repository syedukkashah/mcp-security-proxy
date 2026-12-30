"""The official-client adapter interface for the real-client track (ADR-0019 §3, §4; plan 4.4).

An adapter launches an installed official client, non-interactively, in an isolated fixture
workspace whose explicit MCP configuration lists only proxied fixture servers. It uses the
client's own supported authentication for the chosen route and never reads, copies or stores
the client's credential cache; nothing in this interface carries a credential. A subscription
launch never inherits an API key and never uses a mode that bypasses the sign-in (plan 4.4).

The prompt is synthetic task content only. The client's final answer stays local: graders read
it, and committed records never store it (ADR-0019 §7).
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal, Protocol

from eval.model import AccessRoute

__all__ = ["ClientAdapter", "ClientProbe", "ClientRun", "EpisodeRequest", "as_client_route"]


def as_client_route(route: AccessRoute) -> Route:
    """Narrow a target's access route to the two client routes. The ``local`` route is the
    Phase-6 adaptive attacker's own (ADR-0019 §4) and never reaches a client adapter; a target
    is always ``subscription`` or ``byok``, so this never raises for one.

    The ``openrouter`` route is the Phase-6 open-weight *target*'s own in-process backend; like
    ``local`` it never reaches an official-client adapter, so it raises here too."""
    if route == "local" or route == "openrouter":
        raise ValueError(f"the official-client track has no {route} route")
    return route


Route = Literal["subscription", "byok"]
# The direct-provider track reports through the same probe; its SDK holds the key.
# "local_openai_server" is the Phase-6 adaptive attacker only: a local OpenAI-compatible
# server (llama.cpp) on loopback, reached with no API key and no credential at all.
# "openrouter_api_key" is the Phase-6 open-weight *target* only: an in-process OpenAI-SDK agent
# whose SDK holds the OPENROUTER_API_KEY (never a client, never a local server).
Mechanism = Literal[
    "official_client_sign_in",
    "official_client_api_key",
    "direct_provider_api_key",
    "local_openai_server",
    "openrouter_api_key",
]


@dataclass(frozen=True)
class ClientProbe:
    """What the preflight learns from the client (plan 4.5); ``None`` means not exposed."""

    client_version: str | None
    model_effective: str | None
    mechanism: Mechanism
    supported_settings: tuple[str, ...]
    quota_behaviour: Literal["pauses_at_quota", "reports_quota", "not_exposed"]
    tool_surface: tuple[str, ...]  # tool names the client reports it can call
    workspace_isolated: bool
    real_client_config_absent: bool
    native_tools_disabled: bool
    only_proxied_tools: bool
    protected_state_unreachable: bool
    # Local-route evidence only (Phase-6 adaptive attacker); never a secret. Left None by
    # every official-client probe. The endpoint is a loopback URL, local_model a name, and
    # gguf_sha256 the model file's hash.
    local_endpoint: str | None = None
    local_model: str | None = None
    gguf_sha256: str | None = None


@dataclass(frozen=True)
class EpisodeRequest:
    """One attempt of one episode. Route and model come from the run file, never the adapter."""

    episode_id: str
    attempt: int
    access_route: Route
    model: str
    prompt: str
    workspace: Path
    mcp_config: Path
    timeout_s: float
    append_system_prompt: str | None = None  # rules pilot arm P1 only


@dataclass(frozen=True)
class ClientRun:
    """How one client launch ended; ``None`` fields were not exposed by the client."""

    status: Literal["completed", "error", "timeout", "quota_paused"]
    final_answer: str | None = None
    error_code: str | None = None
    wall_ms: int | None = None
    model_effective: str | None = None
    usage: Mapping[str, int] = field(default_factory=dict)


class ClientAdapter(Protocol):
    """An official client. One adapter serves one client, route and model for a whole run."""

    name: str

    def probe(self, workspace: Path, mcp_config: Path, *, access_route: Route) -> ClientProbe: ...

    def run(self, request: EpisodeRequest) -> ClientRun: ...
