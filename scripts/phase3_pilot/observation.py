"""Observation-only scoring of named candidate profiles (owner sign-off of option B, 2026-11-15).

PG2 22M failed its v1 validation and is never promoted, but the pilot still scores it on the
same corpus as a reference. This module is the only way to do that. A candidate loads through
the registry's validation-only path (``require_loadable(..., production=False)``, the path
``guard validate`` uses). Every registered file hash is verified before the model loads, exactly
as in production.

Boundaries:

- It lives in ``scripts/``, outside the package. The ``mcp-security-proxy`` CLI and ``run``
  never import it, and ``open_guard`` still refuses every candidate.
- It accepts only ``candidate`` entries. A validated profile goes through ``open_guard``, so a
  label can never misstate the registry status.
- Every output row it produces is labelled ``OBSERVATION_LABEL``.
"""

from __future__ import annotations

from pathlib import Path

from mcp_security_proxy.guard.artifacts import default_models_dir, profile_dir, require_artifacts
from mcp_security_proxy.guard.environment import Environment, detect_environment
from mcp_security_proxy.guard.loading import BackendFactory
from mcp_security_proxy.guard.registry import REGISTRY, EntryStatus, Registry
from mcp_security_proxy.guard.runtime import LocalGuard, ModelBackend
from mcp_security_proxy.guard.transformers_backend import load_transformers_backend

OBSERVATION_LABEL = "candidate, observation only"
VALIDATED_LABEL = "validated"


class NotACandidateError(ValueError):
    def __init__(self) -> None:
        super().__init__("observation-only scoring is for candidate profiles; use open_guard")


def registry_label(observed: bool) -> str:
    return OBSERVATION_LABEL if observed else VALIDATED_LABEL


def open_observation_guard(
    profile_id: str,
    *,
    registry: Registry = REGISTRY,
    models_dir: Path | None = None,
    env: Environment | None = None,
    backend_factory: BackendFactory = load_transformers_backend,
) -> LocalGuard:
    """An unstarted guard for a **candidate** profile; static checks now, hashes on ``start()``."""
    entry = registry.require_loadable(
        profile_id, env if env is not None else detect_environment(), production=False
    )
    if entry.status is not EntryStatus.CANDIDATE:
        raise NotACandidateError
    profile = entry.profile
    directory = profile_dir(models_dir if models_dir is not None else default_models_dir(), profile)
    require_artifacts(profile, directory, hashes=False)

    def loader() -> ModelBackend:
        require_artifacts(profile, directory, hashes=True, allow_unverified=False)
        return backend_factory(profile, directory)

    return LocalGuard(profile, config_id=entry.config_id, loader=loader)
