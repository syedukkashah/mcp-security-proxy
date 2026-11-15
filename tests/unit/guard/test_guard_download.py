"""guard download logic with huggingface_hub fully mocked: listed files only, pinned revision,
verification, deletion on mismatch, no token handling."""

from __future__ import annotations

import hashlib
import sys
import types
from pathlib import Path
from typing import Any

import pytest

from mcp_security_proxy.guard.artifacts import MANIFEST_NAME, FileState, profile_dir
from mcp_security_proxy.guard.catalog import PROFILES
from mcp_security_proxy.guard.download import DownloadError, describe, download, hf_fetch
from mcp_security_proxy.guard.profiles import HashSource, ModelFile, Profile

CONTENT = {"model.safetensors": b"weights!", "config.json": b'{"a": 1}'}
TOKEN_VALUE = "hf_do_not_print_me"  # noqa: S105 - a fake value the test must never see printed


def _profile() -> Profile:
    files = (
        ModelFile(
            path="model.safetensors",
            size=8,
            sha256=hashlib.sha256(CONTENT["model.safetensors"]).hexdigest(),
            sha256_source=HashSource.HF_LFS,
        ),
        ModelFile(path="config.json", size=8, sha256=None, sha256_source=HashSource.UNKNOWN),
    )
    return PROFILES["horizon-small"].model_copy(update={"files": files})


class FakeFetch:
    def __init__(self, content: dict[str, bytes] = CONTENT) -> None:
        self.content = content
        self.calls: list[tuple[str, str, str]] = []

    def __call__(self, repo_id: str, filename: str, revision: str, local_dir: Path) -> Path:
        self.calls.append((repo_id, filename, revision))
        path = local_dir / filename
        path.write_bytes(self.content[filename])
        return path


def test_describe_shows_terms_for_a_gated_model() -> None:
    text = "\n".join(describe(PROFILES["pg2-22m"]))
    assert "meta-llama/Llama-Prompt-Guard-2-22M" in text
    assert PROFILES["pg2-22m"].revision in text
    assert "Llama 4 Community License" in text
    assert "manual approval" in text
    assert "personal data" in text
    assert "MB" in text


def test_describe_ungated_model() -> None:
    text = "\n".join(describe(PROFILES["wolf-small"]))
    assert "ungated" in text
    assert "Apache-2.0" in text
    assert "POOLING.json" in text


def test_fetches_only_listed_files_at_the_pinned_revision(tmp_path: Path) -> None:
    profile, fetch = _profile(), FakeFetch()
    result = download(profile, tmp_path, fetch=fetch)
    assert fetch.calls == [
        (profile.model_id, "model.safetensors", profile.revision),
        (profile.model_id, "config.json", profile.revision),
    ]
    assert result.ok
    assert result.directory == profile_dir(tmp_path, profile)
    assert [c.state for c in result.checks] == [FileState.OK, FileState.UNVERIFIED]
    assert result.checks[1].sha256 == hashlib.sha256(CONTENT["config.json"]).hexdigest()
    assert (result.directory / MANIFEST_NAME).is_file()


def test_mismatched_file_is_deleted_and_no_manifest_is_written(tmp_path: Path) -> None:
    bad = {**CONTENT, "model.safetensors": b"WEIGHTS!"}
    result = download(_profile(), tmp_path, fetch=FakeFetch(bad))
    assert not result.ok
    assert result.checks[0].state is FileState.HASH_MISMATCH
    assert not (result.directory / "model.safetensors").exists()
    assert (result.directory / "config.json").exists()
    assert not (result.directory / MANIFEST_NAME).exists()


def test_fetch_errors_report_the_type_only(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HF_TOKEN", TOKEN_VALUE)

    class GatedRepoError(Exception):
        pass

    def gated(repo_id: str, filename: str, revision: str, local_dir: Path) -> Path:
        raise GatedRepoError(f"401 for token {TOKEN_VALUE}")

    with pytest.raises(DownloadError) as info:
        download(_profile(), tmp_path, fetch=gated)
    message = str(info.value)
    assert "not been approved" in message
    assert "GatedRepoError" in message
    assert TOKEN_VALUE not in message
    assert info.value.__cause__ is None


def test_unexpected_fetch_location_is_refused(tmp_path: Path) -> None:
    def elsewhere(repo_id: str, filename: str, revision: str, local_dir: Path) -> Path:
        path = tmp_path / "elsewhere"
        path.write_bytes(b"x")
        return path

    with pytest.raises(DownloadError, match="unexpected location"):
        download(_profile(), tmp_path / "models", fetch=elsewhere)


def test_hf_fetch_uses_huggingface_hub_without_passing_a_token(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[dict[str, Any]] = []

    def hf_hub_download(**kwargs: Any) -> str:
        calls.append(kwargs)
        return str(Path(kwargs["local_dir"]) / kwargs["filename"])

    fake = types.ModuleType("huggingface_hub")
    fake.hf_hub_download = hf_hub_download  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "huggingface_hub", fake)
    path = hf_fetch("org/model", "config.json", "a" * 40, tmp_path)
    assert path == tmp_path / "config.json"
    assert calls == [
        {
            "repo_id": "org/model",
            "filename": "config.json",
            "revision": "a" * 40,
            "local_dir": str(tmp_path),
        }
    ]


def test_hf_fetch_without_the_extra(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(sys.modules, "huggingface_hub", None)
    with pytest.raises(DownloadError, match=r"\[guard\] extra"):
        hf_fetch("org/model", "config.json", "a" * 40, tmp_path)
