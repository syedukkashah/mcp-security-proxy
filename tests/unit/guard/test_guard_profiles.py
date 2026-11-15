"""Detector profiles: invariants, label mappings and the profile-version rule."""

from __future__ import annotations

from typing import Any

import pytest
from pydantic import ValidationError

from mcp_security_proxy.core import ContentCategory
from mcp_security_proxy.guard.catalog import PROFILES
from mcp_security_proxy.guard.profiles import (
    Aggregation,
    AggregationSpec,
    HashSource,
    ModelFile,
    Profile,
    WindowSpec,
)

# Changing a profile changes its fingerprint. Bump the profile's ``version`` and record the new
# fingerprint here in the same reviewed change; never edit a fingerprint for an unchanged version.
RECORDED_FINGERPRINTS = {
    ("pg2-22m", 1): "32787af537227ab5508e95be470fad93c1ec9148b48f6dc1da143366128048e6",
    ("pg2-22m", 2): "6d5f6c020c9844a6d133c3f688a664700247a278a70092ac77afee19385baaad",
    ("horizon-small", 1): "0f82f033a0dbd9d90406189266704635bd00b5e7939bebb382401d4acd570c2c",
    ("wolf-small", 1): "f87218c9a2c2eaf2544f40f1b3f3295410e9f400d2487b2df8b3108937b014d2",
}


@pytest.mark.parametrize("profile_id", sorted(PROFILES))
def test_profile_changes_need_a_version_bump(profile_id: str) -> None:
    profile = PROFILES[profile_id]
    key = (profile.profile_id, profile.version)
    assert key in RECORDED_FINGERPRINTS, "new profile version: record its fingerprint"
    assert profile.fingerprint() == RECORDED_FINGERPRINTS[key], (
        "profile changed without a version bump"
    )


def test_three_candidate_profiles() -> None:
    assert set(PROFILES) == {"pg2-22m", "horizon-small", "wolf-small"}


@pytest.mark.parametrize(
    ("profile_id", "malicious_label"),
    [("horizon-small", "INJECTION"), ("wolf-small", "INJECTION")],
)
def test_malicious_index_points_at_the_injection_label(
    profile_id: str, malicious_label: str
) -> None:
    profile = PROFILES[profile_id]
    assert profile.labels is not None
    assert profile.labels[profile.malicious_index] == malicious_label
    assert profile.num_labels == 2


def test_pg2_literal_labels_and_honest_artifact_provenance() -> None:
    profile = PROFILES["pg2-22m"]
    assert profile.version == 2
    assert profile.labels == ("LABEL_0", "LABEL_1")
    assert profile.license.gated == "manual"
    assert (
        profile.revision == profile.tokenizer_revision == "11614a155199674a0a95e6602d6ab0417b790ed0"
    )
    assert profile.window.content == 510
    assert profile.window.max_windows == 8
    assert profile.files[0].sha256_source is HashSource.HF_LFS
    assert (
        profile.files[0].sha256
        == "5120e30bcd536ce285345d9ec104bea6bd6e8f94365b99a340c764f417ea5fa1"
    )
    assert [(f.path, f.sha256, f.git_oid) for f in profile.files[1:]] == [
        (
            "tokenizer.json",
            "6eb983352e73f1697b883a8c3f6b66bdfa336ab3d29dd3687f8316d0ff2789c1",
            "cbff3984b6c696631375e5aa3638183791f3dfc3",
        ),
        (
            "tokenizer_config.json",
            "557b3d33d3f41b81ad769244e506549e98a1857d41dd58160aacd4d98d710b5a",
            "13d6406af565bd9e59dd649afd4c2b48bddb6a4c",
        ),
        (
            "special_tokens_map.json",
            "9463f61e1b109a8eb4688b829260d7c6b1e6dff04c98ff7269bb89e2b92369b9",
            "2c9cb07c8fdeeb5ac3ceafb170592e990b204dcd",
        ),
        (
            "config.json",
            "1dc4742d04507072cafffb7235dc5dba5af9ba126f7a9830b95ed7ec00fd9104",
            "dee8822dafaea58a27fdbe96eb3b6be58472c745",
        ),
    ]
    assert all(f.sha256_source is HashSource.LOCAL_GIT_BLOB for f in profile.files[1:])


def test_local_sha256_provenance_requires_publisher_git_blob() -> None:
    with pytest.raises(ValidationError, match="publisher Git blob"):
        ModelFile(path="a.json", size=1, sha256="a" * 64, sha256_source=HashSource.LOCAL_GIT_BLOB)


@pytest.mark.parametrize("profile_id", sorted(PROFILES))
def test_thresholds_are_provisional_and_cover_every_category(profile_id: str) -> None:
    profile = PROFILES[profile_id]
    assert profile.thresholds_provisional
    assert set(profile.default_thresholds) == set(ContentCategory)
    for thresholds in profile.default_thresholds.values():
        assert (thresholds.low, thresholds.high) == (0.5, 0.9)


@pytest.mark.parametrize("profile_id", sorted(PROFILES))
def test_profiles_list_only_safetensors_and_json(profile_id: str) -> None:
    for file in PROFILES[profile_id].files:
        assert file.path.endswith((".safetensors", ".json"))


def test_window_parameters_match_the_cards() -> None:
    pg2, horizon, wolf = (PROFILES[p] for p in ("pg2-22m", "horizon-small", "wolf-small"))
    assert (pg2.window.size, pg2.window.overlap) == (512, 0)
    assert (horizon.window.size, horizon.window.overlap) == (2048, 512)
    assert (wolf.window.size, wolf.window.overlap) == (2048, 64)
    assert pg2.aggregation.method is horizon.aggregation.method is Aggregation.MAX
    assert wolf.aggregation == AggregationSpec(
        method=Aggregation.SMOOTHMAX, single_temperature=1.0, multi_temperature=0.1
    )
    assert [file.path for file in wolf.files][-1] == "POOLING.json"


@pytest.mark.parametrize(
    "path",
    ["model.bin", "l2/model.joblib", "cascade/head.pt", "../config.json", "weights.pkl", ""],
)
def test_unsafe_file_names_are_rejected(path: str) -> None:
    with pytest.raises(ValidationError):
        ModelFile(path=path, size=1, sha256=None, sha256_source=HashSource.UNKNOWN)


def test_hash_and_source_must_agree() -> None:
    with pytest.raises(ValidationError):
        ModelFile(path="a.json", size=1, sha256=None, sha256_source=HashSource.HF_LFS)
    with pytest.raises(ValidationError):
        ModelFile(path="a.json", size=1, sha256="0" * 64, sha256_source=HashSource.UNKNOWN)


def test_window_content_must_exceed_overlap() -> None:
    with pytest.raises(ValidationError):
        WindowSpec(size=10, overlap=8, special_tokens=2, max_windows=1)
    assert WindowSpec(size=10, overlap=7, special_tokens=2, max_windows=1).content == 8


def test_smoothmax_needs_temperatures_and_max_takes_none() -> None:
    with pytest.raises(ValidationError):
        AggregationSpec(method=Aggregation.SMOOTHMAX, single_temperature=1.0)
    with pytest.raises(ValidationError):
        AggregationSpec(method=Aggregation.MAX, multi_temperature=0.1)


def _profile_data(**changes: Any) -> dict[str, Any]:
    data = PROFILES["horizon-small"].model_dump()
    data.update(changes)
    return data


def test_profile_rejects_inconsistent_values() -> None:
    with pytest.raises(ValidationError, match="malicious_index"):
        Profile.model_validate(_profile_data(malicious_index=2))
    with pytest.raises(ValidationError, match="every content category"):
        Profile.model_validate(_profile_data(default_thresholds={}))
    files = PROFILES["horizon-small"].model_dump()["files"]
    with pytest.raises(ValidationError, match="duplicate"):
        Profile.model_validate(_profile_data(files=[files[0], files[0]]))
    with pytest.raises(ValidationError, match="safetensors"):
        Profile.model_validate(_profile_data(files=files[1:]))


def test_fingerprint_changes_with_any_field() -> None:
    profile = PROFILES["wolf-small"]
    changed = profile.model_copy(update={"max_candidate_chars": profile.max_candidate_chars + 1})
    assert changed.fingerprint() != profile.fingerprint()
    assert profile.total_size == sum(file.size for file in profile.files)
