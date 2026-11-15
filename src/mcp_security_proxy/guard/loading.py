"""Building the production guard (ADR-0009 points 3 and 6). Used by P3-03's CLI wiring.

``open_guard`` runs the **static** checks synchronously, so a guard mode refuses to start before
the upstream is launched: registry entry (validated only), environment and dependency ranges,
known-bad combinations, files present with the registered sizes and a matching manifest. It
returns an unstarted ``LocalGuard``; ``start()`` begins the background warm-up, which first
verifies every file's SHA-256 against the registry and only then loads the model. A hash
mismatch therefore surfaces as a load failure (``wait_ready`` raises), never as a downgrade.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

from mcp_security_proxy.core import GuardSettings
from mcp_security_proxy.guard.artifacts import default_models_dir, profile_dir, require_artifacts
from mcp_security_proxy.guard.environment import Environment, detect_environment
from mcp_security_proxy.guard.profiles import Profile
from mcp_security_proxy.guard.registry import REGISTRY, Registry
from mcp_security_proxy.guard.runtime import LocalGuard, ModelBackend
from mcp_security_proxy.guard.transformers_backend import load_transformers_backend

__all__ = ["BackendFactory", "open_guard"]

BackendFactory = Callable[[Profile, Path], ModelBackend]


def open_guard(
    settings: GuardSettings,
    *,
    registry: Registry = REGISTRY,
    models_dir: Path | None = None,
    env: Environment | None = None,
    backend_factory: BackendFactory = load_transformers_backend,
) -> LocalGuard:
    """Static checks now (raising ``RegistryError`` or ``ArtifactError``); load on ``start()``."""
    entry = registry.require_loadable(
        settings.profile, env if env is not None else detect_environment(), production=True
    )
    profile = entry.profile
    directory = profile_dir(models_dir if models_dir is not None else default_models_dir(), profile)
    require_artifacts(profile, directory, hashes=False)

    def loader() -> ModelBackend:
        require_artifacts(profile, directory, hashes=True, allow_unverified=False)
        return backend_factory(profile, directory)

    return LocalGuard(
        profile, config_id=entry.config_id, loader=loader, max_pending=settings.max_pending
    )
