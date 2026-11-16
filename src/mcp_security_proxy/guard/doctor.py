"""``guard doctor``: read-only diagnosis (ADR-0009 point 5, plan section 4.5).

Static checks (default): the selected profile and its registry entry and status, missing or
mismatched files, installed dependency versions from package metadata (``torch`` is never
imported), platform and CPU constraints (unknown where they cannot be read), known-bad
combinations, and a verdict: ready, or why not. ``self_test=True`` additionally, and only then,
loads the model offline and scores the fixed probes.

It never downloads, repairs, deletes or edits anything, and never contacts any inference API.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from mcp_security_proxy.guard.artifacts import (
    ArtifactError,
    FileState,
    check_files,
    check_manifest,
    profile_dir,
)
from mcp_security_proxy.guard.environment import Environment, detect_environment
from mcp_security_proxy.guard.loading import BackendFactory
from mcp_security_proxy.guard.probes import run_probes
from mcp_security_proxy.guard.profiles import Profile
from mcp_security_proxy.guard.registry import (
    DEFAULT_PROFILE_PROVISIONAL,
    REGISTRY,
    EntryStatus,
    Registry,
    RegistryError,
)
from mcp_security_proxy.guard.runtime import score_texts
from mcp_security_proxy.guard.transformers_backend import load_transformers_backend

__all__ = ["DoctorReport", "run_doctor"]

_FILE_NOTES = {
    FileState.OK: "ok (SHA-256 matches)",
    FileState.GIT_OID_MATCH: "ok (git blob id matches; SHA-256 not yet registered)",
    FileState.UNVERIFIED: "present, unverified (no registered hash)",
    FileState.MISSING: "missing",
    FileState.SIZE_MISMATCH: "wrong size",
    FileState.HASH_MISMATCH: "hash mismatch",
}


@dataclass
class DoctorReport:
    lines: list[str] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)

    @property
    def ready(self) -> bool:
        return not self.problems


def run_doctor(
    profile_id: str | None,
    *,
    models_dir: Path,
    registry: Registry = REGISTRY,
    env: Environment | None = None,
    self_test: bool = False,
    backend_factory: BackendFactory = load_transformers_backend,
) -> DoctorReport:
    """Diagnose one profile. Raises ``UnknownProfileError`` for an unregistered name."""
    entry = registry.get(profile_id)
    profile = entry.profile
    env = env if env is not None else detect_environment()
    report = DoctorReport()
    out, problems = report.lines, report.problems

    default = profile.profile_id == registry.default_profile
    tag = " (default, provisional)" if default and DEFAULT_PROFILE_PROVISIONAL else ""
    out.append(f"profile:      {profile.profile_id}{tag}")
    out.append(f"model:        {profile.model_id} @ {profile.revision}")
    out.append(f"status:       {entry.status.value}")
    out.append(f"config id:    {entry.config_id}")
    if entry.status is not EntryStatus.VALIDATED:
        problems.append("profile is a candidate, not validated: guard modes refuse it")

    out.append(f"platform:     {env.platform} {env.machine}, Python {env.python}")
    cpu = "unknown on this platform" if env.cpu_flags is None else f"{len(env.cpu_flags)} read"
    out.append(f"CPU flags:    {cpu}")
    for dep in entry.dependencies:
        version = env.packages.get(dep.package)
        out.append(f"{dep.package + ':':13} {version or 'not installed'} (needs {dep.specifier})")
    problems.extend(registry.environment_problems(entry, env))
    problems.extend(
        f"known-bad combination: {reason}" for reason in registry.known_bad_reasons(entry, env)
    )

    directory = profile_dir(models_dir, profile)
    out.append(f"model files:  {directory}")
    try:
        check_manifest(profile, directory)
    except (ArtifactError, RegistryError) as exc:
        problems.append(str(exc))
    checks = check_files(profile, directory, hashes=True)
    for check in checks:
        out.append(f"  {check.path}: {_FILE_NOTES[check.state]}")
    if any(check.failed for check in checks):
        problems.append("model files are missing or do not match (run: guard download)")
    elif any(check.state is not FileState.OK for check in checks):
        problems.append("some model files have no registered SHA-256 (see guard validate)")

    if self_test:
        files_ok = not any(check.failed for check in checks)
        _self_test(report, profile, directory, backend_factory, files_ok=files_ok)
    out.append(f"verdict:      {'ready' if report.ready else 'not ready'}")
    out.extend(f"  - {problem}" for problem in problems)
    return report


def _self_test(
    report: DoctorReport,
    profile: Profile,
    directory: Path,
    backend_factory: BackendFactory,
    *,
    files_ok: bool,
) -> None:
    if not files_ok:
        report.problems.append("self-test skipped: model files are missing or do not match")
        return
    try:
        backend = backend_factory(profile, directory)
        run = run_probes(lambda text: score_texts(backend, profile, [text]))
    except Exception as exc:  # the self-test reports; it never repairs
        report.problems.append(f"self-test failed ({type(exc).__name__})")
        return
    for outcome in run.outcomes:
        mark = "ok" if outcome.as_expected else "UNEXPECTED"
        report.lines.append(
            f"  probe {outcome.probe_id}: {outcome.score:.3f} ({outcome.latency_ms:.0f} ms) {mark}"
        )
    if not run.mapping_confirmed:
        report.problems.append("self-test: probe scores do not confirm the label mapping")
    elif not run.all_as_expected:
        report.lines.append("  note: some probes scored on the other side of 0.5")
