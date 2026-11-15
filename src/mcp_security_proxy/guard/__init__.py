"""Local prompt-injection guard (Phase 3, ADR-0009).

Importing this package never imports ``torch`` or ``transformers``: the model runtime is
imported lazily, only when a model is actually loaded (plan section 4.3). Entry points:

* ``REGISTRY`` and ``open_guard`` (production: validated entries only; static checks now,
  hash verification and model loading on ``LocalGuard.start()``);
* ``run_doctor``, ``download``, ``run_validation`` (the ``guard`` CLI subcommands);
* ``StubGuard`` (deterministic, model-free, for tests).
"""

from mcp_security_proxy.guard.artifacts import ArtifactError, default_models_dir
from mcp_security_proxy.guard.catalog import PROFILES
from mcp_security_proxy.guard.doctor import DoctorReport, run_doctor
from mcp_security_proxy.guard.download import DownloadError, describe, download
from mcp_security_proxy.guard.loading import open_guard
from mcp_security_proxy.guard.profiles import Profile
from mcp_security_proxy.guard.registry import (
    DEFAULT_PROFILE_PROVISIONAL,
    REGISTRY,
    EntryStatus,
    Registry,
    RegistryEntry,
    RegistryError,
)
from mcp_security_proxy.guard.runtime import LocalGuard, ModelBackend
from mcp_security_proxy.guard.stub import StubGuard
from mcp_security_proxy.guard.validate import run_validation, write_report

__all__ = [
    "DEFAULT_PROFILE_PROVISIONAL",
    "PROFILES",
    "REGISTRY",
    "ArtifactError",
    "DoctorReport",
    "DownloadError",
    "EntryStatus",
    "LocalGuard",
    "ModelBackend",
    "Profile",
    "Registry",
    "RegistryEntry",
    "RegistryError",
    "StubGuard",
    "default_models_dir",
    "describe",
    "download",
    "open_guard",
    "run_doctor",
    "run_validation",
    "write_report",
]
