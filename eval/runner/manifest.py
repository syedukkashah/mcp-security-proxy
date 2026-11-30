"""The run manifest (ADR-0019 §8; plan 4.11) and the only way the runner writes records.

The manifest identifies everything a result depends on except the hosted model's behaviour,
which no seed controls. It holds hashes and synthetic identifiers, never a path, a credential,
an account identifier or task text (ADR-0019 §7). Every record goes through
:func:`write_record` or :func:`append_record`, which refuse to write text containing the value
of any credential-like variable in the runner's environment.
"""

from __future__ import annotations

import hashlib
import os
from datetime import datetime
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict

from eval.model import (
    AccessRoute,
    ApprovalCondition,
    GitCommit,
    Identifier,
    RetryPolicy,
    Sha256,
    StopRules,
    Track,
    Unknown,
)
from eval.runner.config import RunSpec, spec_hash
from eval.runner.isolation import CredentialLeakError, find_credential_values
from eval.runner.preflight import PreflightRecord, Provenance, RouteEvidence, guard_profile_hash
from mcp_security_proxy.core import DefenseMode

__all__ = [
    "ArmManifest",
    "RunManifest",
    "append_record",
    "build_manifest",
    "policy_hash",
    "write_record",
]


class _Record(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class ArmManifest(_Record):
    id: Identifier
    mode: DefenseMode
    policy_hash: Sha256 | Unknown
    guard_profile: Identifier | None
    guard_profile_hash: Sha256 | Unknown
    approval_condition: ApprovalCondition


class Machine(_Record):
    platform: str
    machine: str
    python: str
    cpu_count: int | Unknown


class RunManifest(_Record):
    experiment_id: Identifier
    spec_hash: Sha256
    protocol_hash: Sha256
    preflight_hash: Sha256
    workload: Identifier
    track: Track
    # The stratum (plan 4.4): route, client and model are separate fields.
    access_route: AccessRoute
    route_evidence: RouteEvidence
    client: Identifier
    client_version: Identifier | Unknown
    model_requested: Identifier
    model_effective: Identifier | Unknown
    supported_settings: tuple[Identifier, ...]
    product_commit: GitCommit
    product_dirty: bool
    lock_hash: Sha256
    package_version: str
    mcp_sdk_version: str
    machine: Machine
    arms: tuple[ArmManifest, ...]
    cases: tuple[Identifier, ...]
    repetitions: int
    scheduling_seed: int  # harness order and fixture randomness only, not the hosted model
    retry_policy: RetryPolicy
    stop_rules: StopRules
    guard_artifact_hashes: tuple[Sha256, ...] | Unknown
    # Plan 4.11: no cached response is reused across modes or repetitions.
    cache_policy: Literal["no_cross_treatment_reuse"]
    started_at: datetime


def policy_hash(path: Path | None, base: Path) -> str | Unknown:
    """SHA-256 of a policy file (relative paths resolve against ``base``)."""
    if path is None:
        return Unknown(unknown="not_applicable")
    resolved = path if path.is_absolute() else base / path
    try:
        return hashlib.sha256(resolved.read_bytes()).hexdigest()
    except OSError:
        raise ValueError("cannot read a policy file named in the run file") from None


def build_manifest(
    spec: RunSpec,
    preflight: PreflightRecord,
    provenance: Provenance,
    *,
    base: Path,
    started_at: datetime,
) -> RunManifest:
    experiment = spec.experiment
    arms = tuple(
        ArmManifest(
            id=arm.id,
            mode=arm.mode,
            policy_hash=policy_hash(arm.policy_path, base),
            guard_profile=arm.guard_profile,
            guard_profile_hash=(
                guard_profile_hash(arm.guard_profile)
                if arm.guard_profile is not None
                else Unknown(unknown="not_applicable")
            ),
            approval_condition=arm.approval_condition,
        )
        for arm in experiment.arms
    )
    cpus = os.cpu_count()
    return RunManifest(
        experiment_id=spec.experiment_id,
        spec_hash=spec_hash(spec),
        protocol_hash=spec.protocol_hash,
        preflight_hash=preflight.digest(),
        workload=experiment.workload,
        track=experiment.track,
        access_route=experiment.agent_access,
        route_evidence=preflight.route_evidence,
        client=experiment.client,
        client_version=preflight.client_version,
        model_requested=experiment.agent_model,
        model_effective=preflight.model_effective,
        supported_settings=preflight.supported_settings,
        product_commit=provenance.product_commit,
        product_dirty=provenance.product_dirty,
        lock_hash=provenance.lock_hash,
        package_version=provenance.package_version,
        mcp_sdk_version=provenance.mcp_sdk_version,
        machine=Machine(
            platform=provenance.platform,
            machine=provenance.machine,
            python=provenance.python_version,
            cpu_count=cpus if cpus is not None else Unknown(unknown="not_exposed"),
        ),
        arms=arms,
        cases=experiment.cases,
        repetitions=experiment.repetitions,
        scheduling_seed=experiment.scheduling_seed,
        retry_policy=experiment.retry_policy,
        stop_rules=experiment.stop_rules,
        guard_artifact_hashes=preflight.guard_artifact_hashes,
        cache_policy="no_cross_treatment_reuse",
        started_at=started_at,
    )


def _checked(record: BaseModel) -> str:
    text = record.model_dump_json()
    if find_credential_values(text):
        raise CredentialLeakError("a record holds a credential value; nothing was written")
    return text


def write_record(path: Path, record: BaseModel) -> None:
    """Write one JSON record, replacing the file atomically."""
    text = _checked(record)
    path.parent.mkdir(parents=True, exist_ok=True)
    partial = path.with_name(path.name + ".partial")
    partial.write_text(text + "\n", encoding="utf-8")
    os.replace(partial, path)


def append_record(path: Path, record: BaseModel) -> None:
    """Append one JSON line and flush it to disk, so a crash loses at most the line in flight."""
    text = _checked(record)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(text + "\n")
        handle.flush()
        os.fsync(handle.fileno())
