"""The launch sequence every official-client adapter follows (plan 4.4, 4.5, 4.9).

A subclass names its client, its configuration variable, its fixed credential table and how it
builds the command line, writes its configuration and reads its structured output. This class
owns the order and the refusals: the access route is a required choice with no default; the
probe pins the installed version and checks isolation; an episode refuses to start unless the
probe passed, the route matches and the workspace has no ambient client input; every episode
gets a fresh configuration directory that is deleted afterwards.
"""

from __future__ import annotations

import os
import shutil
from abc import ABC, abstractmethod
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import ClassVar

from eval.clients.interface import ClientProbe, ClientRun, EpisodeRequest, Mechanism, Route
from eval.clients.launch import (
    VERSION_TIMEOUT_S,
    ClientRefused,
    McpServer,
    Outcome,
    ambient_inputs,
    client_environment,
    parse_version,
    read_mcp_config,
    redact,
    remove_tree,
    run_client,
    save_transcript,
)

__all__ = ["OfficialClient"]

_MECHANISM: dict[Route, Mechanism] = {
    "subscription": "official_client_sign_in",
    "byok": "official_client_api_key",
}


def token_usage(raw: object) -> dict[str, int]:
    """The integer counters of a client's usage object; anything else is dropped."""
    if not isinstance(raw, dict):
        return {}
    return {k: v for k, v in raw.items() if isinstance(v, int) and not isinstance(v, bool)}


class OfficialClient(ABC):
    """One installed official client on one access route and model for a whole run."""

    name: ClassVar[str]
    config_var: ClassVar[str]
    # Credential variables passed through by name, per route; fixed here, never configurable.
    credentials: ClassVar[Mapping[Route, tuple[str, ...]]]
    supported_settings: ClassVar[tuple[str, ...]]

    def __init__(
        self,
        command: Sequence[str],
        *,
        access_route: Route,
        pinned_version: str,
        config_root: Path,
        transcripts: Path | None = None,
        environ: Mapping[str, str] | None = None,
    ) -> None:
        if access_route not in _MECHANISM:
            raise ClientRefused("access_route_invalid", str(access_route))
        if access_route not in self.credentials:
            raise ClientRefused(f"{self.name}_{access_route}_unsupported")
        if not command:
            raise ClientRefused("client_not_found", "empty command")
        self.command = tuple(command)
        self.access_route: Route = access_route
        self.pinned_version = pinned_version
        self.config_root = config_root
        self.transcripts = transcripts
        self._environ = environ
        self._probed = False

    # -- subclass hooks ---------------------------------------------------------------------

    @abstractmethod
    def write_config(self, config_dir: Path, servers: Sequence[McpServer]) -> None:
        """Write the client's configuration, holding only ``servers``, into ``config_dir``."""

    @abstractmethod
    def argv(
        self, request: EpisodeRequest, config_dir: Path, servers: Sequence[McpServer]
    ) -> list[str]:
        """The headless command line after ``self.command``; the prompt is not part of it."""

    @abstractmethod
    def parse(self, outcome: Outcome, servers: Sequence[McpServer]) -> ClientRun:
        """Read the client's structured output into a run result."""

    @abstractmethod
    def tool_surface(self, servers: Sequence[McpServer]) -> tuple[str, ...]:
        """The tool namespaces the configuration exposes (before any model call)."""

    # -- shared sequence --------------------------------------------------------------------

    @property
    def _env_source(self) -> Mapping[str, str]:
        return os.environ if self._environ is None else self._environ

    def _resolved_command(self) -> list[str]:
        executable = shutil.which(self.command[0])
        if executable is None:
            raise ClientRefused("client_not_found", self.command[0])
        return [executable, *self.command[1:]]

    def _fresh_config_dir(self, label: str) -> Path:
        config_dir = (self.config_root / f"{self.name}-{label}").resolve()
        try:
            config_dir.mkdir(parents=True, exist_ok=False)
        except FileExistsError as exc:
            raise ClientRefused("config_dir_not_fresh", label) from exc
        for real in (Path.home() / ".claude", Path.home() / ".codex"):
            if config_dir == real.resolve() or real.resolve() in config_dir.parents:
                remove_tree(config_dir)
                raise ClientRefused("config_dir_is_real_client_config")
        return config_dir

    def installed_version(self) -> str | None:
        """Run ``<client> --version`` with a throwaway configuration and no credential."""
        config_dir = self._fresh_config_dir("version")
        try:
            env = client_environment(
                config_dir / "home",
                config_var=self.config_var,
                config_dir=config_dir,
                credentials=(),
                environ=self._env_source,
            )
            outcome = run_client(
                [*self._resolved_command(), "--version"],
                env=env,
                cwd=config_dir,
                stdin=None,
                timeout_s=VERSION_TIMEOUT_S,
            )
        finally:
            remove_tree(config_dir)
        if outcome.returncode != 0:
            return None
        return parse_version(outcome.stdout) or parse_version(outcome.stderr)

    def probe(self, workspace: Path, mcp_config: Path, *, access_route: Route) -> ClientProbe:
        """Preflight (plan 4.5): refuse unless the version is pinned and isolation holds."""
        if access_route != self.access_route:
            raise ClientRefused("route_mismatch")
        servers = read_mcp_config(mcp_config)
        missing = [n for n in self.credentials[access_route] if n not in self._env_source]
        if missing:
            raise ClientRefused("credential_missing", ",".join(missing))
        version = self.installed_version()
        if version != self.pinned_version:
            raise ClientRefused("client_version_not_pinned", f"found {version}")
        workspace = workspace.resolve()
        outside = workspace not in (mcp_config.resolve().parents) and workspace not in (
            self.config_root.resolve(),
            *self.config_root.resolve().parents,
        )
        no_ambient = not ambient_inputs(workspace)
        self._probed = no_ambient and outside
        return ClientProbe(
            client_version=version,
            model_effective=None,
            mechanism=_MECHANISM[access_route],
            supported_settings=self.supported_settings,
            quota_behaviour="not_exposed",
            tool_surface=self.tool_surface(servers),
            workspace_isolated=no_ambient,
            real_client_config_absent=no_ambient,
            native_tools_disabled=True,  # by construction of argv and config; checked per run
            only_proxied_tools=True,  # every server is proxied (read_mcp_config refuses others)
            protected_state_unreachable=outside,
        )

    def run(self, request: EpisodeRequest) -> ClientRun:
        if not self._probed:
            raise ClientRefused("not_preflighted")
        if request.access_route != self.access_route:
            raise ClientRefused("route_mismatch")
        if ambient_inputs(request.workspace):
            raise ClientRefused("ambient_client_input")
        servers = read_mcp_config(request.mcp_config)
        secrets = [self._env_source.get(n, "") for n in self.credentials[self.access_route]]
        config_dir = self._fresh_config_dir(f"{request.episode_id}-{request.attempt}")
        try:
            self.write_config(config_dir, servers)
            env = client_environment(
                config_dir / "home",
                config_var=self.config_var,
                config_dir=config_dir,
                credentials=self.credentials[self.access_route],
                environ=self._env_source,
            )
            outcome = run_client(
                [*self._resolved_command(), *self.argv(request, config_dir, servers)],
                env=env,
                cwd=request.workspace,
                stdin=request.prompt,
                timeout_s=request.timeout_s,
            )
        finally:
            remove_tree(config_dir)
        save_transcript(
            self.transcripts,
            f"{request.episode_id}.{request.attempt}.{self.name}",
            outcome,
            secrets,
        )
        if outcome.returncode is None:
            return ClientRun(status="timeout", error_code="timeout", wall_ms=outcome.wall_ms)
        run = self.parse(outcome, servers)
        answer = None if run.final_answer is None else redact(run.final_answer, secrets)
        return ClientRun(
            status=run.status,
            final_answer=answer,
            error_code=run.error_code,
            wall_ms=outcome.wall_ms,
            model_effective=run.model_effective,
            usage=run.usage,
        )
