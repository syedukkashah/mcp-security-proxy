"""The preflight compatibility record (plan 4.5) and the provenance it starts from.

Before the first live episode of a stratum the runner writes this record and the owner signs it
off by passing its hash back (``python -m eval.run --approve-preflight``). Every field is
required: a record that lacks one does not validate, and a record whose isolation checks did
not all pass never starts an episode. Route evidence names the mechanism and who holds the
credential, never the credential.
"""

from __future__ import annotations

import hashlib
import platform
import subprocess
import sys
from collections.abc import Iterable
from dataclasses import dataclass
from importlib import metadata
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, model_validator

from eval.model import AccessRoute, ArmConfig, GitCommit, Identifier, Sha256, Unknown
from mcp_security_proxy.guard import PROFILES, ArtifactError, default_models_dir
from mcp_security_proxy.guard.artifacts import profile_dir, require_artifacts

__all__ = [
    "PreflightError",
    "PreflightRecord",
    "Provenance",
    "RouteEvidence",
    "collect_provenance",
    "guard_artifacts",
    "guard_profile_hash",
    "policy_hash",
    "verify_policies",
]

REPOSITORY = Path(__file__).resolve().parents[2]

AuthMechanism = Literal[
    "official_client_sign_in",  # the client's normal sign-in (subscription)
    "official_client_api_key",  # supported API-key authentication of the client (byok)
    "direct_provider_api_key",  # the direct-provider adapter's SDK reads it (byok, L4)
    "local_openai_server",  # Phase-6 adaptive attacker: a local model on loopback, no key
    "openrouter_api_key",  # Phase-6 open-weight target: an in-process SDK holds OPENROUTER_API_KEY
]
QuotaBehaviour = Literal["pauses_at_quota", "reports_quota", "not_exposed"]


class PreflightError(Exception):
    """The preflight could not be completed or did not pass; no episode was started."""


class _Record(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class RouteEvidence(_Record):
    """Non-secret evidence of the access route (plan 4.4); it holds no credential.

    The local route (Phase-6 adaptive attacker) carries its own non-secret evidence: the
    loopback ``endpoint``, the ``local_model`` name and the model file's ``gguf_sha256``.
    These fields stay ``None`` on every other route, and none of them is ever a secret.
    """

    route: AccessRoute
    mechanism: AuthMechanism
    credential_holder: Literal["client", "provider_sdk", "none"]
    endpoint: str | None = None
    local_model: str | None = None
    gguf_sha256: Sha256 | None = None

    @model_validator(mode="after")
    def _route_matches(self) -> RouteEvidence:
        if self.route == "local":
            # The local attacker holds no credential; the route is proven by the endpoint,
            # the model name and the gguf hash, none of which is a secret.
            if self.mechanism != "local_openai_server":
                raise ValueError(f"mechanism {self.mechanism} is not the local route")
            if self.credential_holder != "none":
                raise ValueError("the local route holds no credential")
            if not (self.endpoint and self.local_model and self.gguf_sha256):
                raise ValueError("local route evidence needs endpoint, model and gguf sha256")
            return self
        if (
            self.endpoint is not None
            or self.local_model is not None
            or self.gguf_sha256 is not None
        ):
            raise ValueError("local route evidence is set on a non-local route")
        if self.route == "openrouter":
            # Phase-6 open-weight target: an in-process OpenAI-SDK agent holds the key
            # (OPENROUTER_API_KEY) and sends it only as the bearer token; no client, no server.
            if self.mechanism != "openrouter_api_key":
                raise ValueError(f"mechanism {self.mechanism} is not the openrouter route")
            if self.credential_holder != "provider_sdk":
                raise ValueError("the openrouter route's key is held by the provider sdk")
            return self
        # ADR-0019 §4: subscription access is the client's normal sign-in, with no API-key
        # fallback; a BYOK run uses an API key.
        if (self.route == "subscription") != (self.mechanism == "official_client_sign_in"):
            raise ValueError(f"mechanism {self.mechanism} is not the {self.route} route")
        expected = "provider_sdk" if self.mechanism == "direct_provider_api_key" else "client"
        if self.credential_holder != expected:
            raise ValueError(f"the credential of {self.mechanism} is held by the {expected}")
        return self


class PreflightRecord(_Record):
    """Plan 4.5: everything the owner reviews before a stratum's first live episode."""

    experiment_id: Identifier
    spec_hash: Sha256
    product_commit: GitCommit
    product_dirty: bool
    lock_hash: Sha256
    mcp_sdk_version: str
    transport: Literal["stdio"]
    client: Identifier
    client_version: Identifier | Unknown
    model_requested: Identifier
    model_effective: Identifier | Unknown
    access_route: AccessRoute
    route_evidence: RouteEvidence
    supported_settings: tuple[Identifier, ...]
    quota_behaviour: QuotaBehaviour
    tool_surface: tuple[Identifier, ...]
    # Isolation (plan 4.5); each must be true before an episode starts.
    workspace_isolated: bool
    real_client_config_absent: bool
    native_tools_disabled: bool
    only_proxied_tools: bool
    protected_state_unreachable: bool
    guard_artifacts_verified: bool | Unknown
    guard_artifact_hashes: tuple[Sha256, ...] | Unknown

    @model_validator(mode="after")
    def _route_consistent(self) -> PreflightRecord:
        if self.route_evidence.route != self.access_route:
            raise ValueError("route evidence is for another access route")
        return self

    def failed_checks(self) -> list[str]:
        checks = {
            "workspace_isolated": self.workspace_isolated,
            "real_client_config_absent": self.real_client_config_absent,
            "native_tools_disabled": self.native_tools_disabled,
            "only_proxied_tools": self.only_proxied_tools,
            "protected_state_unreachable": self.protected_state_unreachable,
            "guard_artifacts_verified": self.guard_artifacts_verified is not False,
        }
        return [name for name, passed in checks.items() if not passed]

    def digest(self) -> str:
        return hashlib.sha256(self.model_dump_json().encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class Provenance:
    """Facts about this checkout and machine, collected once per run."""

    product_commit: str
    product_dirty: bool
    lock_hash: str
    package_version: str
    mcp_sdk_version: str
    python_version: str
    platform: str
    machine: str


def _git(*args: str) -> str:
    try:
        completed = subprocess.run(  # noqa: S603 - fixed git arguments, no shell
            ["git", *args],  # noqa: S607 - git from PATH, as every developer tool here
            cwd=REPOSITORY,
            capture_output=True,
            text=True,
            check=True,
            timeout=30,
        )
    except (OSError, subprocess.SubprocessError):
        raise PreflightError("cannot read the git commit of this checkout") from None
    return completed.stdout.strip()


def collect_provenance() -> Provenance:
    try:
        lock = (REPOSITORY / "uv.lock").read_bytes()
    except OSError:
        raise PreflightError("cannot read uv.lock") from None
    return Provenance(
        product_commit=_git("rev-parse", "HEAD"),
        product_dirty=_git("status", "--porcelain") != "",
        lock_hash=hashlib.sha256(lock).hexdigest(),
        package_version=metadata.version("mcp-security-proxy"),
        mcp_sdk_version=metadata.version("mcp"),
        python_version=".".join(str(part) for part in sys.version_info[:3]),
        platform=platform.system(),
        machine=platform.machine(),
    )


def policy_hash(path: Path | None, base: Path) -> str | Unknown:
    """SHA-256 of a policy file (relative paths resolve against ``base``)."""
    if path is None:
        return Unknown(unknown="not_applicable")
    resolved = path if path.is_absolute() else base / path
    try:
        return hashlib.sha256(resolved.read_bytes()).hexdigest()
    except OSError:
        raise ValueError("cannot read a policy file named in the run file") from None


def verify_policies(arms: Iterable[ArmConfig], base: Path) -> None:
    """Refuse a policy whose file differs from the hash the run file declares (plan 4.8).

    Runs before the probe, any episode and any billable call. There is no override: a changed
    policy needs a new run file. The message names the error code and the arm, never a hash.
    """
    for arm in arms:
        if arm.policy_path is None:
            continue
        try:
            actual = policy_hash(arm.policy_path, base)
        except ValueError:
            raise PreflightError(
                f"policy_unreadable: arm {arm.id}: cannot read its policy file"
            ) from None
        if actual != arm.policy_sha256:
            raise PreflightError(
                f"policy_hash_mismatch: arm {arm.id}: the policy file's SHA-256 differs from "
                "policy_sha256 in the run file"
            )


def guard_profile_hash(profile_id: str) -> str:
    """A hash of a guard profile's registered artifact hashes (identifies the profile)."""
    profile = PROFILES.get(profile_id)
    if profile is None:
        raise PreflightError(f"unknown guard profile: {profile_id}")
    joined = "\n".join(sorted(file.sha256 or "" for file in profile.files))
    return hashlib.sha256(f"{profile_id}\n{joined}".encode()).hexdigest()


def guard_artifacts(
    profiles: set[str], models_dir: Path | None = None
) -> tuple[bool | Unknown, tuple[str, ...] | Unknown]:
    """Whether the installed files match the registered hashes, and those hashes.

    ``not_applicable`` when no arm uses a guard. The check hashes every model file.
    """
    if not profiles:
        return Unknown(unknown="not_applicable"), Unknown(unknown="not_applicable")
    root = models_dir if models_dir is not None else default_models_dir()
    verified = True
    hashes: list[str] = []
    for profile_id in sorted(profiles):
        profile = PROFILES.get(profile_id)
        if profile is None:
            raise PreflightError(f"unknown guard profile: {profile_id}")
        hashes.extend(file.sha256 for file in profile.files if file.sha256)
        try:
            require_artifacts(profile, profile_dir(root, profile), hashes=True)
        except ArtifactError:
            verified = False
    return verified, tuple(sorted(hashes))
