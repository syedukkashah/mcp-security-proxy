"""Model files on disk: location, identity checks and the download manifest (plan section 4.4).

Files live in a proxy-owned directory, ``<user data dir>/guard/models/<profile>/<revision>/``,
never in the shared Hugging Face cache, so the proxy alone decides what is there. A file is
identified by its size and SHA-256 (or, where no SHA-256 is registered yet, by its git blob
SHA-1, a weaker check). ``guard download`` writes a small manifest naming the model and revision;
a manifest for another model or revision refuses to load.

Error messages are fixed text and never contain file contents.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any

import platformdirs

from mcp_security_proxy.guard.profiles import ModelFile, Profile
from mcp_security_proxy.guard.registry import UnknownModelError, WrongRevisionError

__all__ = [
    "MANIFEST_NAME",
    "ArtifactError",
    "FileCheck",
    "FileState",
    "check_file",
    "check_files",
    "check_manifest",
    "default_models_dir",
    "git_blob_oid",
    "profile_dir",
    "require_artifacts",
    "sha256_file",
    "write_manifest",
]

MANIFEST_NAME = ".mcp-security-proxy-manifest.json"  # cannot collide with a profile file name
_CHUNK = 1 << 20


class ArtifactError(Exception):
    """Model files are missing or not the registered ones. The message is fixed text."""


class FileState(StrEnum):
    OK = "ok"  # SHA-256 matches the registry
    GIT_OID_MATCH = "git_oid_match"  # no SHA-256 registered; the git blob id matches
    UNVERIFIED = "unverified"  # nothing registered to compare with
    PRESENT = "present"  # size matches; hashes not computed (static check)
    MISSING = "missing"
    SIZE_MISMATCH = "size_mismatch"
    HASH_MISMATCH = "hash_mismatch"


_FAILED = {FileState.MISSING, FileState.SIZE_MISMATCH, FileState.HASH_MISMATCH}


@dataclass(frozen=True)
class FileCheck:
    path: str
    state: FileState
    sha256: str | None = None  # computed, when hashes were checked

    @property
    def failed(self) -> bool:
        return self.state in _FAILED


def default_models_dir() -> Path:
    return platformdirs.user_data_path("mcp-security-proxy", appauthor=False) / "guard" / "models"


def profile_dir(root: Path, profile: Profile) -> Path:
    return root / profile.profile_id / profile.revision


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(_CHUNK):
            digest.update(chunk)
    return digest.hexdigest()


def git_blob_oid(path: Path) -> str:
    """Git's blob id: SHA-1 of ``b"blob <size>\\0"`` plus the content (what the HF API lists)."""
    digest = hashlib.sha1(usedforsecurity=False)
    digest.update(f"blob {path.stat().st_size}\0".encode("ascii"))
    with path.open("rb") as handle:
        while chunk := handle.read(_CHUNK):
            digest.update(chunk)
    return digest.hexdigest()


def check_file(directory: Path, file: ModelFile, *, hashes: bool) -> FileCheck:
    path = directory / file.path
    if not path.is_file():
        return FileCheck(file.path, FileState.MISSING)
    if path.stat().st_size != file.size:
        return FileCheck(file.path, FileState.SIZE_MISMATCH)
    if not hashes:
        return FileCheck(file.path, FileState.PRESENT)
    computed = sha256_file(path)
    if file.sha256 is not None:
        state = FileState.OK if computed == file.sha256 else FileState.HASH_MISMATCH
    elif file.git_oid is not None:
        matched = git_blob_oid(path) == file.git_oid
        state = FileState.GIT_OID_MATCH if matched else FileState.HASH_MISMATCH
    else:
        state = FileState.UNVERIFIED
    return FileCheck(file.path, state, computed)


def check_files(profile: Profile, directory: Path, *, hashes: bool) -> tuple[FileCheck, ...]:
    return tuple(check_file(directory, file, hashes=hashes) for file in profile.files)


def _read_manifest(directory: Path) -> dict[str, Any] | None:
    path = directory / MANIFEST_NAME
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise ArtifactError("guard model manifest is unreadable") from None
    if not isinstance(data, dict):
        raise ArtifactError("guard model manifest is unreadable")
    return data


def check_manifest(profile: Profile, directory: Path) -> None:
    """Refuse a directory whose manifest names another model or revision (none is fine)."""
    data = _read_manifest(directory)
    if data is None:
        return
    if data.get("model_id") != profile.model_id:
        raise UnknownModelError
    if data.get("revision") != profile.revision:
        raise WrongRevisionError


def write_manifest(profile: Profile, directory: Path, checks: tuple[FileCheck, ...]) -> None:
    data = {
        "model_id": profile.model_id,
        "revision": profile.revision,
        "profile_id": profile.profile_id,
        "profile_version": profile.version,
        "files": {check.path: check.sha256 for check in checks},
    }
    (directory / MANIFEST_NAME).write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def require_artifacts(
    profile: Profile, directory: Path, *, hashes: bool, allow_unverified: bool = False
) -> tuple[FileCheck, ...]:
    """Check every file (and the manifest); raise ``ArtifactError`` on the first problem.

    Production passes ``allow_unverified=False``: every file needs a registered SHA-256 match.
    ``guard validate`` passes ``True`` so it can compute and report the missing hashes.
    """
    check_manifest(profile, directory)
    checks = check_files(profile, directory, hashes=hashes)
    states = {check.state for check in checks}
    if FileState.MISSING in states:
        raise ArtifactError("guard model files are missing (run: guard download)")
    if FileState.SIZE_MISMATCH in states:
        raise ArtifactError("a guard model file has the wrong size")
    if FileState.HASH_MISMATCH in states:
        raise ArtifactError("a guard model file failed hash verification")
    weak = {FileState.UNVERIFIED, FileState.GIT_OID_MATCH}
    if hashes and not allow_unverified and states & weak:
        raise ArtifactError("a guard model file has no registered SHA-256")
    return checks
