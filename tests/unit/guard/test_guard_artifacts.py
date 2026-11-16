"""Model files on disk: sizes, SHA-256, git blob ids and the manifest."""

from __future__ import annotations

import hashlib
import json
import subprocess
from pathlib import Path

import pytest

from mcp_security_proxy.guard.artifacts import (
    MANIFEST_NAME,
    ArtifactError,
    FileState,
    check_file,
    check_files,
    check_manifest,
    default_models_dir,
    git_blob_oid,
    profile_dir,
    require_artifacts,
    sha256_file,
    write_manifest,
)
from mcp_security_proxy.guard.catalog import PROFILES
from mcp_security_proxy.guard.profiles import HashSource, ModelFile, Profile
from mcp_security_proxy.guard.registry import UnknownModelError, WrongRevisionError

WEIGHTS = b"fake weights"
CONFIG = b'{"id2label": {}}'


def _git_oid(content: bytes) -> str:
    # Git's blob id is SHA-1 by definition; it is an identity check here, not a security hash.
    return hashlib.sha1(b"blob %d\0" % len(content) + content, usedforsecurity=False).hexdigest()


def _profile(*, weights_hash: bool = True, config_git: bool = True) -> Profile:
    files = (
        ModelFile(
            path="model.safetensors",
            size=len(WEIGHTS),
            sha256=hashlib.sha256(WEIGHTS).hexdigest() if weights_hash else None,
            sha256_source=HashSource.HF_LFS if weights_hash else HashSource.UNKNOWN,
        ),
        ModelFile(
            path="config.json",
            size=len(CONFIG),
            sha256=None,
            sha256_source=HashSource.UNKNOWN,
            git_oid=_git_oid(CONFIG) if config_git else None,
        ),
    )
    return PROFILES["horizon-small"].model_copy(update={"files": files})


def _write(directory: Path, weights: bytes = WEIGHTS, config: bytes = CONFIG) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "model.safetensors").write_bytes(weights)
    (directory / "config.json").write_bytes(config)
    return directory


def test_models_live_in_a_proxy_owned_directory_per_revision(tmp_path: Path) -> None:
    profile = PROFILES["wolf-small"]
    assert profile_dir(tmp_path, profile) == tmp_path / "wolf-small" / profile.revision
    root = default_models_dir()
    assert root.parts[-2:] == ("guard", "models")
    assert "mcp-security-proxy" in root.parts


def test_hashes_match_independent_tools(tmp_path: Path) -> None:
    path = tmp_path / "f.json"
    path.write_bytes(CONFIG)
    assert sha256_file(path) == hashlib.sha256(CONFIG).hexdigest()
    assert git_blob_oid(path) == _git_oid(CONFIG)


def test_git_blob_oid_matches_git_itself(tmp_path: Path) -> None:
    path = tmp_path / "f.json"
    path.write_bytes(CONFIG)
    git = subprocess.run(  # noqa: S603 - fixed arguments, no shell
        ["git", "hash-object", str(path)],  # noqa: S607 - git is required to develop this repo
        capture_output=True,
        text=True,
        check=False,
    )
    if git.returncode != 0:
        pytest.skip("git is not available")
    assert git_blob_oid(path) == git.stdout.strip()


def test_static_check_sees_presence_and_size_only(tmp_path: Path) -> None:
    directory = _write(tmp_path, weights=b"X" * len(WEIGHTS))  # same size, wrong content
    states = [check.state for check in check_files(_profile(), directory, hashes=False)]
    assert states == [FileState.PRESENT, FileState.PRESENT]


def test_full_check_states(tmp_path: Path) -> None:
    profile = _profile()
    directory = _write(tmp_path / "ok")
    checks = check_files(profile, directory, hashes=True)
    assert [c.state for c in checks] == [FileState.OK, FileState.GIT_OID_MATCH]
    assert checks[0].sha256 == hashlib.sha256(WEIGHTS).hexdigest()
    bad = _write(tmp_path / "bad", weights=b"X" * len(WEIGHTS), config=b"Y" * len(CONFIG))
    assert [c.state for c in check_files(profile, bad, hashes=True)] == [
        FileState.HASH_MISMATCH,
        FileState.HASH_MISMATCH,
    ]
    unknown = _profile(weights_hash=False, config_git=False)
    assert {c.state for c in check_files(unknown, directory, hashes=True)} == {FileState.UNVERIFIED}


def test_missing_and_wrong_size(tmp_path: Path) -> None:
    profile = _profile()
    assert check_file(tmp_path, profile.files[0], hashes=True).state is FileState.MISSING
    (tmp_path / "model.safetensors").write_bytes(WEIGHTS + b"!")
    assert check_file(tmp_path, profile.files[0], hashes=True).state is FileState.SIZE_MISMATCH


@pytest.mark.parametrize(
    ("weights", "config", "message"),
    [
        (None, CONFIG, "missing"),
        (WEIGHTS + b"!", CONFIG, "wrong size"),
        (b"X" * len(WEIGHTS), CONFIG, "hash verification"),
    ],
)
def test_require_artifacts_refuses(
    tmp_path: Path, weights: bytes | None, config: bytes, message: str
) -> None:
    tmp_path.joinpath("config.json").write_bytes(config)
    if weights is not None:
        tmp_path.joinpath("model.safetensors").write_bytes(weights)
    with pytest.raises(ArtifactError, match=message):
        require_artifacts(_profile(), tmp_path, hashes=True)


def test_production_needs_a_registered_sha256_for_every_file(tmp_path: Path) -> None:
    directory = _write(tmp_path)
    with pytest.raises(ArtifactError, match="no registered SHA-256"):
        require_artifacts(_profile(), directory, hashes=True)
    checks = require_artifacts(_profile(), directory, hashes=True, allow_unverified=True)
    assert [c.state for c in checks] == [FileState.OK, FileState.GIT_OID_MATCH]


def test_manifest_round_trip_and_wrong_identity(tmp_path: Path) -> None:
    profile = _profile()
    directory = _write(tmp_path)
    check_manifest(profile, directory)  # no manifest: fine
    write_manifest(profile, directory, check_files(profile, directory, hashes=True))
    data = json.loads((directory / MANIFEST_NAME).read_text(encoding="utf-8"))
    assert data["revision"] == profile.revision
    assert data["files"]["model.safetensors"] == hashlib.sha256(WEIGHTS).hexdigest()
    check_manifest(profile, directory)
    with pytest.raises(WrongRevisionError):
        check_manifest(profile.model_copy(update={"revision": "e" * 40}), directory)
    with pytest.raises(UnknownModelError):
        check_manifest(profile.model_copy(update={"model_id": "other/model"}), directory)
    with pytest.raises(WrongRevisionError):
        require_artifacts(
            profile.model_copy(update={"revision": "e" * 40}), directory, hashes=False
        )


@pytest.mark.parametrize("content", ["not json", "[1, 2]"])
def test_unreadable_manifest_is_refused(tmp_path: Path, content: str) -> None:
    (tmp_path / MANIFEST_NAME).write_text(content, encoding="utf-8")
    with pytest.raises(ArtifactError, match="manifest is unreadable"):
        check_manifest(_profile(), tmp_path)
