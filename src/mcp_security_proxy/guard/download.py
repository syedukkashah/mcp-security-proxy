"""``guard download``: explicit, consented model downloads (ADR-0009 point 5, plan section 4.5).

Nothing is ever downloaded implicitly. The CLI first shows ``describe(profile)`` (model,
revision, size, license, access requirements) and fetches only with ``--accept-license``. Only
the profile's listed files are fetched, at the pinned revision, into the proxy-owned model
directory; every file is then checked against the registry (SHA-256, or the git blob id where no
SHA-256 is registered yet) and **deleted on mismatch**. ``huggingface_hub`` is imported lazily
and uses the user's existing Hugging Face login or ``HF_TOKEN`` by itself: the proxy never reads,
passes or prints a token.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from mcp_security_proxy.guard.artifacts import (
    FileCheck,
    check_files,
    profile_dir,
    write_manifest,
)
from mcp_security_proxy.guard.profiles import Profile

__all__ = ["DownloadError", "DownloadResult", "Fetcher", "describe", "download", "hf_fetch"]

# (repo_id, filename, revision, local_dir) -> path of the fetched file
Fetcher = Callable[[str, str, str, Path], Path]

_ACCESS_HINT = {
    "GatedRepoError": "access to this gated model has not been approved for your account",
    "RepositoryNotFoundError": "the model was not found or your account cannot access it",
    "RevisionNotFoundError": "the pinned revision was not found",
    "EntryNotFoundError": "a listed file was not found at the pinned revision",
}


class DownloadError(Exception):
    """A download failed. The message is fixed text plus an exception type name."""


@dataclass(frozen=True)
class DownloadResult:
    directory: Path
    checks: tuple[FileCheck, ...]

    @property
    def ok(self) -> bool:
        return not any(check.failed for check in self.checks)


def describe(profile: Profile) -> list[str]:
    """What ``guard download`` would fetch and under which terms (printed before consent)."""
    lines = [
        f"profile:   {profile.profile_id} (version {profile.version})",
        f"model:     {profile.model_id}",
        f"revision:  {profile.revision}",
        f"files:     {', '.join(file.path for file in profile.files)}",
        f"size:      {profile.total_size / 1_000_000:.1f} MB",
        f"license:   {profile.license.name} ({profile.license.url})",
    ]
    if profile.license.gated == "no":
        lines.append("access:    ungated (no account or approval needed)")
    else:
        lines.append("access:    gated, manual approval")
        lines.extend(f"  - {requirement}" for requirement in profile.license.requirements)
    return lines


def hf_fetch(repo_id: str, filename: str, revision: str, local_dir: Path) -> Path:
    """Fetch one file with ``huggingface_hub`` (imported lazily). No token is passed: the
    library uses an existing login or ``HF_TOKEN`` itself."""
    try:
        from huggingface_hub import hf_hub_download
    except ImportError:
        raise DownloadError(
            "huggingface_hub is not installed (install the [guard] extra)"
        ) from None
    path = hf_hub_download(
        repo_id=repo_id, filename=filename, revision=revision, local_dir=str(local_dir)
    )
    return Path(str(path))


def download(profile: Profile, root: Path, *, fetch: Fetcher = hf_fetch) -> DownloadResult:
    """Fetch the profile's listed files, verify them, delete mismatches, record a manifest."""
    directory = profile_dir(root, profile)
    directory.mkdir(parents=True, exist_ok=True)
    for file in profile.files:
        try:
            fetched = fetch(profile.model_id, file.path, profile.revision, directory)
        except DownloadError:
            raise
        except Exception as exc:  # network, HTTP, authorization: report the type only
            name = type(exc).__name__
            hint = _ACCESS_HINT.get(name, "download failed")
            raise DownloadError(f"{file.path}: {hint} ({name})") from None
        if fetched.resolve() != (directory / file.path).resolve():
            raise DownloadError(f"{file.path}: fetched to an unexpected location")
    checks = check_files(profile, directory, hashes=True)
    for check in checks:
        if check.failed:
            (directory / check.path).unlink(missing_ok=True)
    result = DownloadResult(directory, checks)
    if result.ok:
        write_manifest(profile, directory, checks)
    return result
