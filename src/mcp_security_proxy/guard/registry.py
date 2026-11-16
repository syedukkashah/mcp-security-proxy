"""Registry of deployment combinations (ADR-0009 point 3, plan section 4.4).

An entry pins one profile (model, revision, file hashes) to a runtime, dependency version
ranges, precision and platform constraints. Anything not in the registry refuses to start.

Status: every entry starts as ``candidate``. Only the explicit ``guard validate`` command loads a
candidate (a validation-only path never handed to the pipeline); a **reviewed code change** then
moves the entry to ``validated``, citing the report. Production loading accepts only
``validated`` entries. A locally produced report never changes what production trusts.

Matching hashes prove file identity; validation proves deployment fidelity; neither proves that
the classifier detects attacks reliably.

Known-bad combinations are rejected specifically (there is no blanket INT8 ban; Phase 3
registers no INT8 artifact anyway). Error messages are fixed text.

Phase 3 status (owner sign-off of option B, 2026-11-15): ``horizon-small`` and ``wolf-small`` are
``validated`` only on the exact stack their reports measured (``MEASURED_*`` below); guard modes
refuse to start anywhere else until a runtime matrix exists. ``pg2-22m`` failed its v1 probe gate
and stays a ``candidate``.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from mcp_security_proxy.guard.catalog import PROFILES
from mcp_security_proxy.guard.environment import (
    Environment,
    parse_specifier,
    version_in_range,
)
from mcp_security_proxy.guard.profiles import Profile
from mcp_security_proxy.guard.windows import INPUT_ASSEMBLY_VERSION

__all__ = [
    "DEFAULT_PROFILE_PROVISIONAL",
    "REGISTRY",
    "DependencyRange",
    "EntryStatus",
    "KnownBadCombination",
    "KnownBadCombinationError",
    "NotValidatedError",
    "Precision",
    "Registry",
    "RegistryEntry",
    "RegistryError",
    "UnknownModelError",
    "UnknownProfileError",
    "UnsupportedEnvironmentError",
    "WrongRevisionError",
]


class _Model(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class EntryStatus(StrEnum):
    CANDIDATE = "candidate"  # loadable only by ``guard validate``
    VALIDATED = "validated"  # set only by a reviewed code change citing a validation report


class Precision(StrEnum):
    FP32 = "fp32"
    # Representable only so a known-bad rule can name it; no Phase 3 entry uses it.
    INT8_DYNAMIC = "int8-dynamic"


class RegistryError(Exception):
    """A guard configuration refuses to start. The message is fixed text."""


class UnknownProfileError(RegistryError):
    def __init__(self) -> None:
        super().__init__("unknown guard profile")


class UnknownModelError(RegistryError):
    def __init__(self) -> None:
        super().__init__("model is not in the guard registry")


class WrongRevisionError(RegistryError):
    def __init__(self) -> None:
        super().__init__("model revision is not the registered revision")


class NotValidatedError(RegistryError):
    def __init__(self) -> None:
        super().__init__("guard profile is a candidate and has not been validated")


class UnsupportedEnvironmentError(RegistryError):
    """The platform, Python or a dependency version is outside the entry's ranges."""


class KnownBadCombinationError(RegistryError):
    """The combination matches a known-bad rule."""


class DependencyRange(_Model):
    package: str = Field(min_length=1)
    specifier: str = Field(min_length=1)

    @field_validator("specifier")
    @classmethod
    def _parsable(cls, value: str) -> str:
        parse_specifier(value)
        return value


class RegistryEntry(_Model):
    profile: Profile
    status: EntryStatus
    dependencies: tuple[DependencyRange, ...]
    python: str = ">=3.11,<3.14"
    precision: Precision = Precision.FP32
    platforms: frozenset[str] = frozenset({"win32", "linux", "darwin"})
    machines: frozenset[str] = frozenset({"x86_64", "arm64"})
    required_cpu_flags: frozenset[str] = frozenset()
    validation_report: str | None = None  # the reviewed report a validated entry cites

    @field_validator("python")
    @classmethod
    def _python(cls, value: str) -> str:
        parse_specifier(value)
        return value

    @model_validator(mode="after")
    def _validated_entries_are_complete(self) -> RegistryEntry:
        if self.status is EntryStatus.VALIDATED:
            if any(file.sha256 is None for file in self.profile.files):
                raise ValueError("a validated entry needs the SHA-256 of every file")
            if self.profile.labels is None:
                raise ValueError("a validated entry needs a confirmed label mapping")
            if self.validation_report is None:
                raise ValueError("a validated entry must cite its validation report")
        return self

    @property
    def config_id(self) -> str:
        """Profile version, model, revision, every file hash, the runtime and the input assembly.

        The input-assembly version (``windows.INPUT_ASSEMBLY_VERSION``, P3-09) is included so
        inspection records scored under an earlier way of building the document never match.
        """
        identity = {
            "input_assembly": INPUT_ASSEMBLY_VERSION,
            "profile": self.profile.profile_id,
            "profile_version": self.profile.version,
            "profile_fingerprint": self.profile.fingerprint(),
            "model": self.profile.model_id,
            "revision": self.profile.revision,
            "files": {file.path: file.sha256 for file in self.profile.files},
            "runtime": self.profile.runtime.value,
            "precision": self.precision.value,
            "dependencies": {dep.package: dep.specifier for dep in self.dependencies},
        }
        canonical = json.dumps(identity, sort_keys=True, separators=(",", ":"))
        digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        return f"{self.profile.profile_id}-v{self.profile.version}-{digest[:24]}"


class KnownBadCombination(_Model):
    """A specific combination that must be refused. Unset fields match anything; every set
    field must match. A rule on missing CPU flags matches when the flags are unknown."""

    reason: str = Field(min_length=1)
    profile_ids: frozenset[str] | None = None
    precisions: frozenset[Precision] | None = None
    platforms: frozenset[str] | None = None
    machines: frozenset[str] | None = None
    missing_cpu_flags: frozenset[str] = frozenset()
    dependency: DependencyRange | None = None  # matches when the installed version is in range

    def matches(self, entry: RegistryEntry, env: Environment) -> bool:
        checks = [
            self.profile_ids is None or entry.profile.profile_id in self.profile_ids,
            self.precisions is None or entry.precision in self.precisions,
            self.platforms is None or env.platform in self.platforms,
            self.machines is None or env.machine in self.machines,
            not self.missing_cpu_flags
            or env.cpu_flags is None
            or not self.missing_cpu_flags <= env.cpu_flags,
            self.dependency is None
            or version_in_range(
                env.packages.get(self.dependency.package), self.dependency.specifier
            ),
        ]
        return all(checks)


class Registry:
    """The deployment combinations the proxy may load."""

    def __init__(
        self,
        entries: Iterable[RegistryEntry],
        *,
        default_profile: str,
        known_bad: Iterable[KnownBadCombination] = (),
    ) -> None:
        self._entries = {entry.profile.profile_id: entry for entry in entries}
        if default_profile not in self._entries:
            raise ValueError("the default profile must be registered")
        if self._entries[default_profile].profile.license.gated != "no":
            raise ValueError("the default profile must be ungated")
        self.default_profile = default_profile
        self.known_bad = tuple(known_bad)

    @property
    def profile_ids(self) -> tuple[str, ...]:
        return tuple(sorted(self._entries))

    def get(self, profile_id: str | None) -> RegistryEntry:
        """The entry for ``profile_id`` (``None``: the default profile)."""
        entry = self._entries.get(self.default_profile if profile_id is None else profile_id)
        if entry is None:
            raise UnknownProfileError
        return entry

    def entry_for_model(self, model_id: str, revision: str) -> RegistryEntry:
        """The entry registering exactly this model at exactly this revision."""
        candidates = [e for e in self._entries.values() if e.profile.model_id == model_id]
        if not candidates:
            raise UnknownModelError
        for entry in candidates:
            if entry.profile.revision == revision:
                return entry
        raise WrongRevisionError

    def environment_problems(self, entry: RegistryEntry, env: Environment) -> list[str]:
        """Fixed messages for every way ``env`` falls outside the entry's constraints."""
        problems: list[str] = []
        if env.platform not in entry.platforms:
            problems.append("platform is not supported by this guard profile")
        if env.machine not in entry.machines:
            problems.append("CPU architecture is not supported by this guard profile")
        if not version_in_range(env.python, entry.python):
            problems.append("Python version is outside the supported range")
        for dep in entry.dependencies:
            version = env.packages.get(dep.package)
            if version is None:
                problems.append(f"{dep.package} is not installed (install the [guard] extra)")
            elif not version_in_range(version, dep.specifier):
                problems.append(f"{dep.package} {version} is outside {dep.specifier}")
        if entry.required_cpu_flags:
            if env.cpu_flags is None:
                problems.append("required CPU features cannot be read on this platform")
            elif not entry.required_cpu_flags <= env.cpu_flags:
                problems.append("required CPU features are missing")
        return problems

    def known_bad_reasons(self, entry: RegistryEntry, env: Environment) -> list[str]:
        return [rule.reason for rule in self.known_bad if rule.matches(entry, env)]

    def require_loadable(
        self, profile_id: str | None, env: Environment, *, production: bool
    ) -> RegistryEntry:
        """Return the entry, or raise why it must not be loaded here.

        ``production=True`` (the pipeline) accepts only validated entries;
        ``production=False`` is the validation-only path of ``guard validate``.
        """
        entry = self.get(profile_id)
        if production and entry.status is not EntryStatus.VALIDATED:
            raise NotValidatedError
        reasons = self.known_bad_reasons(entry, env)
        if reasons:
            raise KnownBadCombinationError(f"known-bad guard combination: {reasons[0]}")
        problems = self.environment_problems(entry, env)
        if problems:
            raise UnsupportedEnvironmentError(f"unsupported guard environment: {problems[0]}")
        return entry


# Ranges of the [guard] extra in pyproject.toml, used by candidate entries.
GUARD_DEPENDENCIES = (
    DependencyRange(package="torch", specifier=">=2.10,<3"),
    DependencyRange(package="transformers", specifier=">=5.10,<6"),
    DependencyRange(package="tokenizers", specifier=">=0.23.1,<0.24"),
    DependencyRange(package="safetensors", specifier=">=0.8,<0.9"),
)

# The exact stack measured by both passing P3-05a validation reports (their ``environment``
# section). A validated entry is restricted to it: one platform, one architecture, one Python
# release and ``==`` pins for every [guard] distribution (``environment.GUARD_PACKAGES``).
MEASURED_PLATFORMS = frozenset({"win32"})
MEASURED_MACHINES = frozenset({"x86_64"})
MEASURED_PYTHON = "==3.12.6"
MEASURED_DEPENDENCIES = (
    DependencyRange(package="torch", specifier="==2.15.0"),
    DependencyRange(package="transformers", specifier="==5.23.0"),
    DependencyRange(package="tokenizers", specifier="==0.23.3"),
    DependencyRange(package="safetensors", specifier="==0.8.0"),
    DependencyRange(package="huggingface-hub", specifier="==2.4.0"),
)

# Reports as committed on phase-3/integration; identical to the evidence commit b7e3fef.
EVIDENCE_COMMIT = "b7e3fef"


def _measured(profile_id: str, report: str) -> RegistryEntry:
    """A validated entry pinned to the measured stack, citing ``report@EVIDENCE_COMMIT``."""
    return RegistryEntry(
        profile=PROFILES[profile_id],
        status=EntryStatus.VALIDATED,
        dependencies=MEASURED_DEPENDENCIES,
        python=MEASURED_PYTHON,
        platforms=MEASURED_PLATFORMS,
        machines=MEASURED_MACHINES,
        validation_report=f"{report}@{EVIDENCE_COMMIT}",
    )


# The default must be ungated (owner, 2026-11-15). Wolf Small is the **provisional** default:
# owner-signed P3-05t design call (calibration split), kept after the held-out check
# (docs/research/phase-3/pilot/). Provisional until Phase 6 calibration.
DEFAULT_PROFILE_PROVISIONAL = True

REGISTRY = Registry(
    (
        _measured("horizon-small", "docs/research/phase-3/validation-horizon-small.json"),
        _measured("wolf-small", "docs/research/phase-3/validation-wolf-small.json"),
        # Failed v1 validation (docs/research/phase-3/validation-pg2-22m-authenticated.json):
        # never promoted; scored only by the pilot's observation-only path.
        RegistryEntry(
            profile=PROFILES["pg2-22m"],
            status=EntryStatus.CANDIDATE,
            dependencies=GUARD_DEPENDENCIES,
        ),
    ),
    default_profile="wolf-small",
    known_bad=(
        KnownBadCombination(
            reason=(
                "Wolf's dynamic INT8 artifacts return near-random scores on x86 CPUs "
                "without AVX-512 VNNI"
            ),
            profile_ids=frozenset({"wolf-small"}),
            precisions=frozenset({Precision.INT8_DYNAMIC}),
            machines=frozenset({"x86_64"}),
            missing_cpu_flags=frozenset({"avx512_vnni"}),
        ),
    ),
)
