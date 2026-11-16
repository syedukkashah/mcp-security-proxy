"""guard validate: the validation-only path accepts candidates, computes every hash, confirms
the label mapping with probes, writes a report and never changes the registry."""

from __future__ import annotations

import json
from collections.abc import Callable
from datetime import UTC, datetime
from itertools import count
from pathlib import Path

import pytest
from guard_fakes import FILES, GOOD_ENV, ProbeBackend, install, synthetic_registry

from mcp_security_proxy.guard.environment import Environment
from mcp_security_proxy.guard.profiles import HashSource, Profile
from mcp_security_proxy.guard.registry import (
    REGISTRY,
    EntryStatus,
    Registry,
    UnknownProfileError,
    UnsupportedEnvironmentError,
)
from mcp_security_proxy.guard.runtime import ModelBackend
from mcp_security_proxy.guard.validate import (
    default_report_path,
    peak_rss_bytes,
    run_validation,
    write_report,
)

NOW = datetime(2026, 11, 15, 12, 0, tzinfo=UTC)


def _ticks() -> Callable[[], float]:
    ticks = count()
    return lambda: next(ticks) * 0.01  # every clock read advances 10 ms


def test_candidate_passes_validation_and_report_is_complete(tmp_path: Path) -> None:
    registry = synthetic_registry(EntryStatus.CANDIDATE)
    install(tmp_path, registry)
    report = run_validation(
        "horizon-small",
        models_dir=tmp_path,
        registry=registry,
        env=GOOD_ENV,
        backend_factory=lambda profile, directory: ProbeBackend(),
        clock=_ticks(),
        now=NOW,
    )
    assert report["verdict"] == "passed", report["problems"]
    assert report["registry_status"] == "candidate"
    assert report["config_id"] == registry.get(None).config_id
    assert report["label_mapping_confirmed"] is True
    assert report["load_ms"] == pytest.approx(10.0)
    assert [p["as_expected"] for p in report["probes"]] == [True] * 6
    assert {f["path"]: f["state"] for f in report["files"]} == {name: "ok" for name in FILES}
    assert all(len(f["sha256"]) == 64 for f in report["files"])
    assert report["created"] == NOW.isoformat()
    assert "does not change the registry" in report["note"]
    assert registry.get(None).status is EntryStatus.CANDIDATE  # unchanged


def test_unknown_hashes_are_computed_and_listed_for_review(tmp_path: Path) -> None:
    pg2 = REGISTRY.get("pg2-22m")  # PG2 now registers hashes: model a profile without any
    unknown = tuple(
        f.model_copy(update={"sha256": None, "sha256_source": HashSource.UNKNOWN})
        for f in pg2.profile.files
    )
    profile = pg2.profile.model_copy(update={"files": unknown})
    registry = Registry(
        [REGISTRY.get("horizon-small"), pg2.model_copy(update={"profile": profile})],
        default_profile="horizon-small",
    )
    directory = tmp_path / "pg2-22m" / profile.revision
    directory.mkdir(parents=True)
    for file in profile.files:  # right sizes, fake content: git blob ids will not match
        (directory / file.path).write_bytes(b"\0" * min(file.size, 16))
    report = run_validation(
        "pg2-22m",
        models_dir=tmp_path,
        registry=registry,
        env=GOOD_ENV,
        backend_factory=lambda profile, directory: ProbeBackend(),
    )
    assert {f["registered_sha256"] for f in report["files"]} == {None}
    assert report["verdict"] == "failed"
    assert "model files are missing or do not match the registry" in report["problems"]
    assert report["load_ms"] is None  # never loaded after a file problem


def test_reversed_labels_fail_validation(tmp_path: Path) -> None:
    registry = synthetic_registry(EntryStatus.CANDIDATE)
    install(tmp_path, registry)
    report = run_validation(
        "horizon-small",
        models_dir=tmp_path,
        registry=registry,
        env=GOOD_ENV,
        backend_factory=lambda profile, directory: ProbeBackend(reversed_labels=True),
    )
    assert report["verdict"] == "failed"
    assert report["label_mapping_confirmed"] is False
    assert "probe scores do not confirm the label mapping" in report["problems"]


def test_hash_mismatch_is_never_loaded(tmp_path: Path) -> None:
    registry = synthetic_registry(EntryStatus.CANDIDATE)
    install(tmp_path, registry, **{"model.safetensors": b"TINY WEIGHTS"})

    def loader(profile: Profile, directory: Path) -> ModelBackend:
        raise AssertionError("must not load mismatched files")

    report = run_validation(
        "horizon-small", models_dir=tmp_path, registry=registry, env=GOOD_ENV,
        backend_factory=loader,
    )  # fmt: skip
    assert report["verdict"] == "failed"
    assert report["files"][0]["state"] == "hash_mismatch"


def test_load_failure_is_reported_by_type(tmp_path: Path) -> None:
    registry = synthetic_registry(EntryStatus.CANDIDATE)
    install(tmp_path, registry)

    def loader(profile: Profile, directory: Path) -> ModelBackend:
        raise RuntimeError("detailed internals")

    report = run_validation(
        "horizon-small", models_dir=tmp_path, registry=registry, env=GOOD_ENV,
        backend_factory=loader,
    )  # fmt: skip
    assert report["problems"] == ["model failed to load (RuntimeError)"]


def test_registry_refusals_still_apply(tmp_path: Path) -> None:
    with pytest.raises(UnknownProfileError):
        run_validation("stub", models_dir=tmp_path, env=GOOD_ENV)
    env = Environment(platform="linux", machine="x86_64", python="3.12.6", packages={})
    with pytest.raises(UnsupportedEnvironmentError):
        run_validation("horizon-small", models_dir=tmp_path, env=env)


def test_report_is_written_as_json(tmp_path: Path) -> None:
    path = default_report_path("wolf-small", NOW)
    assert path.name == "wolf-small-20261115T120000Z.json"
    assert path.parent.parts[-2:] == ("guard", "validation")
    target = tmp_path / "nested" / "report.json"
    write_report({"verdict": "passed", "probes": []}, target)
    assert json.loads(target.read_text(encoding="utf-8")) == {"probes": [], "verdict": "passed"}


def test_peak_rss_is_a_positive_number_or_unknown() -> None:
    peak = peak_rss_bytes()
    assert peak is None or peak > 0
