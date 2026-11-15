"""The local runtime environment, read without importing any model runtime (plan section 4.5).

Package versions come from installed distribution metadata (``importlib.metadata``), so
``guard doctor`` can report them without importing ``torch``. CPU flags are read only where the
operating system exposes them as a plain file (Linux ``/proc/cpuinfo``); elsewhere they are
reported as unknown, and a rule that depends on them treats unknown as unsafe.

Version ranges use a small, strict subset of PEP 440 specifiers (``>=``, ``>``, ``<=``, ``<``,
``==``, ``!=``, comma-separated, numeric releases). A pre-, post- or dev-release never matches a
range: an unvalidated build fails closed. A local label such as ``+cpu`` is ignored.
"""

from __future__ import annotations

import platform
import re
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from importlib import metadata
from pathlib import Path

__all__ = [
    "GUARD_PACKAGES",
    "Environment",
    "detect_environment",
    "installed_version",
    "normalize_machine",
    "parse_specifier",
    "read_cpu_flags",
    "version_in_range",
]

# Distributions of the optional [guard] extra (plan section 4.3).
GUARD_PACKAGES = ("torch", "transformers", "tokenizers", "safetensors", "huggingface-hub")

_RELEASE = re.compile(r"^(\d+(?:\.\d+)*)(\+[A-Za-z0-9.]+)?$")
_CLAUSE = re.compile(r"^(>=|<=|==|!=|>|<)\s*(\d+(?:\.\d+)*)$")


@dataclass(frozen=True)
class Environment:
    """What the registry checks an entry against."""

    platform: str  # sys.platform: "win32", "linux", "darwin"
    machine: str  # normalized: "x86_64", "arm64" or the raw lowercase value
    python: str  # "3.12.6"
    packages: Mapping[str, str | None] = field(default_factory=dict)  # None: not installed
    cpu_flags: frozenset[str] | None = None  # None: unknown on this platform


def normalize_machine(machine: str) -> str:
    value = machine.strip().lower()
    if value in {"amd64", "x86_64", "x64"}:
        return "x86_64"
    if value in {"arm64", "aarch64"}:
        return "arm64"
    return value


def installed_version(distribution: str) -> str | None:
    """The installed version of a distribution, from its metadata; never imports it."""
    try:
        return metadata.version(distribution)
    except metadata.PackageNotFoundError:
        return None


def read_cpu_flags(cpuinfo: Path = Path("/proc/cpuinfo")) -> frozenset[str] | None:
    """CPU feature flags on Linux; ``None`` (unknown) elsewhere or when unreadable."""
    if not sys.platform.startswith("linux"):
        return None
    try:
        text = cpuinfo.read_text(encoding="ascii", errors="replace")
    except OSError:
        return None
    for line in text.splitlines():
        key, _, value = line.partition(":")
        if key.strip() in {"flags", "Features"}:
            return frozenset(value.split())
    return None


def detect_environment(packages: Sequence[str] = GUARD_PACKAGES) -> Environment:
    return Environment(
        platform=sys.platform,
        machine=normalize_machine(platform.machine()),
        python=platform.python_version(),
        packages={name: installed_version(name) for name in packages},
        cpu_flags=read_cpu_flags(),
    )


def _release(version: str) -> tuple[int, ...] | None:
    match = _RELEASE.match(version.strip())
    if match is None:
        return None
    return tuple(int(part) for part in match.group(1).split("."))


def _pad(a: tuple[int, ...], b: tuple[int, ...]) -> tuple[tuple[int, ...], tuple[int, ...]]:
    width = max(len(a), len(b))
    return a + (0,) * (width - len(a)), b + (0,) * (width - len(b))


def parse_specifier(specifier: str) -> list[tuple[str, tuple[int, ...]]]:
    """Parse ``">=5.10,<6"``; raise ``ValueError`` on anything outside the supported subset."""
    clauses: list[tuple[str, tuple[int, ...]]] = []
    for raw in specifier.split(","):
        match = _CLAUSE.match(raw.strip())
        if match is None:
            raise ValueError(f"unsupported version specifier: {raw.strip()!r}")
        clauses.append((match.group(1), tuple(int(p) for p in match.group(2).split("."))))
    return clauses


def version_in_range(version: str | None, specifier: str) -> bool:
    """Whether an installed version satisfies every clause; ``None`` (missing) never does."""
    if version is None:
        return False
    release = _release(version)
    if release is None:
        return False
    for operator, bound in parse_specifier(specifier):
        have, want = _pad(release, bound)
        satisfied = {
            ">=": have >= want,
            ">": have > want,
            "<=": have <= want,
            "<": have < want,
            "==": have == want,
            "!=": have != want,
        }[operator]
        if not satisfied:
            return False
    return True
