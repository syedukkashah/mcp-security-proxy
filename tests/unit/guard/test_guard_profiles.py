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


def test_pg2_labels_stay_unvalidated() -> None:
    # The gated config.json was not read; guard validate confirms the mapping with probes.
    assert PROFILES["pg2-22m"].labels is None
    assert PROFILES["pg2-22m"].license.gated == "manual"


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
