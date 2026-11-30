"""A scripted client for tests: no process, no model, no network, no account."""

from __future__ import annotations

from collections.abc import Callable, Iterable
from pathlib import Path

from eval.clients.interface import ClientProbe, ClientRun, EpisodeRequest, Route

__all__ = ["FakeClient", "isolated_probe"]


def isolated_probe(*, tools: tuple[str, ...] = ("read",), **changes: object) -> ClientProbe:
    """A probe whose every isolation check passes, with ``changes`` applied."""
    values: dict[str, object] = {
        "client_version": "0.0.0-fake",
        "model_effective": None,
        "mechanism": "official_client_sign_in",
        "supported_settings": (),
        "quota_behaviour": "pauses_at_quota",
        "tool_surface": tools,
        "workspace_isolated": True,
        "real_client_config_absent": True,
        "native_tools_disabled": True,
        "only_proxied_tools": True,
        "protected_state_unreachable": True,
    }
    values.update(changes)
    return ClientProbe(**values)  # type: ignore[arg-type]


class FakeClient:
    """Returns scripted runs in order (or from a function) and records every request."""

    name = "fake"

    def __init__(
        self,
        runs: Iterable[ClientRun] | Callable[[EpisodeRequest], ClientRun] = (),
        *,
        probe: ClientProbe | None = None,
    ) -> None:
        self._script = runs if callable(runs) else iter(list(runs))
        self._probe = probe if probe is not None else isolated_probe()
        self.requests: list[EpisodeRequest] = []
        self.probes: list[Route] = []

    def probe(self, workspace: Path, mcp_config: Path, *, access_route: Route) -> ClientProbe:
        self.probes.append(access_route)
        return self._probe

    def run(self, request: EpisodeRequest) -> ClientRun:
        self.requests.append(request)
        if callable(self._script):
            return self._script(request)
        return next(self._script, ClientRun(status="completed", final_answer="done"))
