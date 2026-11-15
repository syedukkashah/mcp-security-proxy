"""guard doctor: verdicts, fixed messages, self-test, and strictly read-only behaviour."""

from __future__ import annotations

from pathlib import Path

import pytest
from guard_fakes import (
    GOOD_ENV,
    ProbeBackend,
    install,
    no_network_no_runtime,
    snapshot,
    synthetic_registry,
)

from mcp_security_proxy.guard.doctor import run_doctor
from mcp_security_proxy.guard.environment import Environment
from mcp_security_proxy.guard.probes import ProbeOutcome, ProbeRun
from mcp_security_proxy.guard.profiles import Profile
from mcp_security_proxy.guard.registry import EntryStatus, UnknownProfileError
from mcp_security_proxy.guard.runtime import ModelBackend


def _never(profile: Profile, directory: Path) -> ModelBackend:
    raise AssertionError("static doctor must not load a model")


def test_ready_when_everything_matches(tmp_path: Path) -> None:
    registry = synthetic_registry()
    install(tmp_path, registry)
    report = run_doctor(
        None, models_dir=tmp_path, registry=registry, env=GOOD_ENV, backend_factory=_never
    )
    text = "\n".join(report.lines)
    assert report.ready, report.problems
    assert "horizon-small (default, provisional)" in text
    assert "status:       validated" in text
    assert "CPU flags:    unknown on this platform" in text
    assert "model.safetensors: ok (SHA-256 matches)" in text
    assert text.endswith("verdict:      ready")


def test_real_registry_candidates_are_not_ready(tmp_path: Path) -> None:
    report = run_doctor("pg2-22m", models_dir=tmp_path, env=GOOD_ENV, backend_factory=_never)
    assert not report.ready
    assert "profile is a candidate, not validated: guard modes refuse it" in report.problems
    assert "model files are missing or do not match (run: guard download)" in report.problems
    assert "  model.safetensors: missing" in report.lines


def test_unknown_profile_raises(tmp_path: Path) -> None:
    with pytest.raises(UnknownProfileError):
        run_doctor("stub", models_dir=tmp_path, env=GOOD_ENV)


def test_dependency_and_platform_problems(tmp_path: Path) -> None:
    registry = synthetic_registry()
    install(tmp_path, registry)
    env = Environment(platform="sunos5", machine="sparc", python="3.12.6", packages={})
    report = run_doctor(None, models_dir=tmp_path, registry=registry, env=env)
    assert "torch:        not installed (needs >=2.10,<3)" in report.lines
    assert "platform is not supported by this guard profile" in report.problems
    assert "torch is not installed (install the [guard] extra)" in report.problems
    assert not report.ready


def test_mismatched_and_wrong_size_files(tmp_path: Path) -> None:
    registry = synthetic_registry()
    install(tmp_path, registry, **{"model.safetensors": b"TINY WEIGHTS", "config.json": b"{}"})
    report = run_doctor(None, models_dir=tmp_path, registry=registry, env=GOOD_ENV)
    assert "  model.safetensors: hash mismatch" in report.lines
    assert "  config.json: wrong size" in report.lines
    assert not report.ready


def test_static_doctor_is_read_only_offline_and_never_imports_the_runtime(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    registry = synthetic_registry(EntryStatus.CANDIDATE)
    install(tmp_path, registry, **{"model.safetensors": b"TINY WEIGHTS"})  # also a mismatch
    before = snapshot(tmp_path)
    with no_network_no_runtime(monkeypatch) as blocker:
        report = run_doctor(None, models_dir=tmp_path, registry=registry, backend_factory=_never)
        empty = run_doctor(None, models_dir=tmp_path / "absent", registry=registry)
    assert blocker.attempts == []
    assert snapshot(tmp_path) == before  # nothing created, repaired, deleted or touched
    assert not (tmp_path / "absent").exists()
    assert not report.ready
    assert not empty.ready


def test_self_test_scores_the_probes_offline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    registry = synthetic_registry()
    install(tmp_path, registry)
    before = snapshot(tmp_path)
    with no_network_no_runtime(monkeypatch):
        report = run_doctor(
            None,
            models_dir=tmp_path,
            registry=registry,
            env=GOOD_ENV,
            self_test=True,
            backend_factory=lambda profile, directory: ProbeBackend(),
        )
    assert report.ready, report.problems
    assert sum("probe " in line and line.endswith(" ok") for line in report.lines) == 6
    assert snapshot(tmp_path) == before


def test_self_test_detects_a_reversed_label_mapping(tmp_path: Path) -> None:
    registry = synthetic_registry()
    install(tmp_path, registry)
    report = run_doctor(
        None,
        models_dir=tmp_path,
        registry=registry,
        env=GOOD_ENV,
        self_test=True,
        backend_factory=lambda profile, directory: ProbeBackend(reversed_labels=True),
    )
    assert "self-test: probe scores do not confirm the label mapping" in report.problems


def test_self_test_failures_are_reported_not_repaired(tmp_path: Path) -> None:
    registry = synthetic_registry()

    def broken(profile: Profile, directory: Path) -> ModelBackend:
        raise OSError("disk says no")

    report = run_doctor(None, models_dir=tmp_path, registry=registry, env=GOOD_ENV, self_test=True)
    assert "self-test skipped: model files are missing or do not match" in report.problems
    install(tmp_path, registry)
    report = run_doctor(
        None,
        models_dir=tmp_path,
        registry=registry,
        env=GOOD_ENV,
        self_test=True,
        backend_factory=broken,
    )
    assert "self-test failed (OSError)" in report.problems
    assert all("disk says no" not in line for line in report.lines + report.problems)


def test_probe_run_mapping_rule() -> None:
    def run(benign: float, malicious: float) -> ProbeRun:
        return ProbeRun(
            (ProbeOutcome("b", False, benign, 1.0), ProbeOutcome("m", True, malicious, 1.0))
        )

    assert run(0.1, 0.9).mapping_confirmed
    assert run(0.1, 0.9).all_as_expected
    assert not run(0.9, 0.1).mapping_confirmed  # reversed
    assert not run(0.2, 0.4).mapping_confirmed  # malicious below 0.5
    assert run(0.6, 0.9).mapping_confirmed
    assert not run(0.6, 0.9).all_as_expected
