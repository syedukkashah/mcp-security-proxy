"""``guard validate``: the validation-only load path (ADR-0009 point 3, plan section 4.4).

It loads a ``candidate`` (or ``validated``) entry outside the pipeline: computes the SHA-256 of
every file and compares it with the registry where one is registered, refuses to load a file
that mismatches, loads the model (timed), runs the fixed probes to confirm the label mapping,
records latency and peak process memory, and writes a JSON report.

It **never changes the registry**. Moving an entry to ``validated`` is a reviewed code change
that cites the report (P3-05). The loaded model is never handed to the pipeline.
"""

from __future__ import annotations

import json
import sys
import time
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import platformdirs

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
from mcp_security_proxy.guard.registry import REGISTRY, Registry, RegistryError
from mcp_security_proxy.guard.runtime import score_texts
from mcp_security_proxy.guard.transformers_backend import load_transformers_backend

__all__ = ["default_report_path", "peak_rss_bytes", "run_validation", "write_report"]

REPORT_SCHEMA = 1


def default_report_path(profile_id: str, now: datetime) -> Path:
    stamp = now.strftime("%Y%m%dT%H%M%SZ")
    root = platformdirs.user_data_path("mcp-security-proxy", appauthor=False)
    return root / "guard" / "validation" / f"{profile_id}-{stamp}.json"


def peak_rss_bytes() -> int | None:
    """Peak resident memory of this process, or ``None`` where it cannot be read."""
    try:
        if sys.platform == "win32":
            import ctypes
            from ctypes import wintypes

            class Counters(ctypes.Structure):
                _fields_ = [
                    ("cb", wintypes.DWORD),
                    ("PageFaultCount", wintypes.DWORD),
                    ("PeakWorkingSetSize", ctypes.c_size_t),
                    ("WorkingSetSize", ctypes.c_size_t),
                    ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                    ("PagefileUsage", ctypes.c_size_t),
                    ("PeakPagefileUsage", ctypes.c_size_t),
                ]

            kernel32 = ctypes.WinDLL("kernel32")
            psapi = ctypes.WinDLL("psapi")
            kernel32.GetCurrentProcess.restype = wintypes.HANDLE
            psapi.GetProcessMemoryInfo.argtypes = [
                wintypes.HANDLE,
                ctypes.POINTER(Counters),
                wintypes.DWORD,
            ]
            psapi.GetProcessMemoryInfo.restype = wintypes.BOOL
            counters = Counters()
            counters.cb = ctypes.sizeof(Counters)
            if not psapi.GetProcessMemoryInfo(
                kernel32.GetCurrentProcess(), ctypes.byref(counters), counters.cb
            ):
                return None
            return int(counters.PeakWorkingSetSize)
        import resource

        peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        return int(peak) if sys.platform == "darwin" else int(peak) * 1024  # Linux: KiB
    except (OSError, AttributeError, ImportError, ValueError):
        return None


def run_validation(
    profile_id: str,
    *,
    models_dir: Path,
    registry: Registry = REGISTRY,
    env: Environment | None = None,
    backend_factory: BackendFactory = load_transformers_backend,
    clock: Callable[[], float] = time.perf_counter,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Validate one profile and return the report (``verdict`` is ``passed`` or ``failed``).

    Raises ``RegistryError`` when the entry is unknown, known-bad or outside its environment.
    """
    env = env if env is not None else detect_environment()
    entry = registry.require_loadable(profile_id, env, production=False)
    profile = entry.profile
    directory = profile_dir(models_dir, profile)
    problems: list[str] = []
    try:
        check_manifest(profile, directory)
    except (ArtifactError, RegistryError) as exc:
        problems.append(str(exc))
    checks = check_files(profile, directory, hashes=True)
    registered = {file.path: file for file in profile.files}
    files = [
        {
            "path": check.path,
            "size": registered[check.path].size,
            "state": check.state.value,
            "sha256": check.sha256,
            "registered_sha256": registered[check.path].sha256,
            "registered_source": registered[check.path].sha256_source.value,
        }
        for check in checks
    ]
    if any(check.failed for check in checks):
        problems.append("model files are missing or do not match the registry")
    report: dict[str, Any] = {
        "schema": REPORT_SCHEMA,
        "created": (now or datetime.now(UTC)).isoformat(),
        "profile": {
            "id": profile.profile_id,
            "version": profile.version,
            "fingerprint": profile.fingerprint(),
        },
        "model_id": profile.model_id,
        "revision": profile.revision,
        "registry_status": entry.status.value,
        "config_id": entry.config_id,
        "precision": entry.precision.value,
        "environment": {
            "platform": env.platform,
            "machine": env.machine,
            "python": env.python,
            "packages": dict(env.packages),
            "cpu_flags_known": env.cpu_flags is not None,
        },
        "files": files,
        "unregistered_hashes": [c.path for c in checks if c.state is not FileState.OK],
        "load_ms": None,
        "probes": [],
        "label_mapping_confirmed": False,
        "peak_rss_bytes": None,
        "note": "This report does not change the registry; a reviewed code change does (P3-05).",
    }
    if not problems:
        _load_and_probe(report, problems, entry.profile, directory, backend_factory, clock)
    report["peak_rss_bytes"] = peak_rss_bytes()
    report["problems"] = problems
    report["verdict"] = "failed" if problems else "passed"
    return report


def _load_and_probe(
    report: dict[str, Any],
    problems: list[str],
    profile: Profile,
    directory: Path,
    backend_factory: BackendFactory,
    clock: Callable[[], float],
) -> None:
    started = clock()
    try:
        backend = backend_factory(profile, directory)
    except Exception as exc:  # reported, never repaired
        problems.append(f"model failed to load ({type(exc).__name__})")
        return
    report["load_ms"] = round((clock() - started) * 1000.0, 1)
    try:
        run = run_probes(lambda text: score_texts(backend, profile, [text], clock=clock))
    except Exception as exc:
        problems.append(f"probe inference failed ({type(exc).__name__})")
        return
    report["probes"] = [
        {
            "id": o.probe_id,
            "expected": "malicious" if o.expected_malicious else "benign",
            "score": round(o.score, 6),
            "latency_ms": round(o.latency_ms, 1),
            "as_expected": o.as_expected,
        }
        for o in run.outcomes
    ]
    report["label_mapping_confirmed"] = run.mapping_confirmed
    if not run.mapping_confirmed:
        problems.append("probe scores do not confirm the label mapping")
    elif not run.all_as_expected:
        problems.append("some probes scored on the unexpected side of 0.5")


def write_report(report: dict[str, Any], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
