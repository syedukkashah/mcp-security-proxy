"""P3-05e promotion (owner sign-off of option B, 2026-11-15): Horizon Small and Wolf Small are
``validated`` only on the exact measured stack; PG2 22M stays a candidate.

Every expected value below was transcribed from the committed validation reports
(``docs/research/phase-3/validation-*.json``, identical at the evidence commit ``b7e3fef``). These
tests read the committed registry and those files only; nothing touches the network or a model.
"""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from mcp_security_proxy.core import GuardSettings
from mcp_security_proxy.guard.environment import GUARD_PACKAGES, Environment, parse_specifier
from mcp_security_proxy.guard.loading import open_guard
from mcp_security_proxy.guard.registry import (
    EVIDENCE_COMMIT,
    REGISTRY,
    EntryStatus,
    NotValidatedError,
    Registry,
    UnsupportedEnvironmentError,
)

ROOT = Path(__file__).resolve().parents[3]
PROMOTED = ("horizon-small", "wolf-small")

# The ``environment`` section shared by every P3-05a report.
MEASURED = Environment(
    platform="win32",
    machine="x86_64",
    python="3.12.6",
    packages={
        "torch": "2.15.0",
        "transformers": "5.23.0",
        "tokenizers": "0.23.3",
        "safetensors": "0.8.0",
        "huggingface-hub": "2.4.0",
    },
    cpu_flags=None,  # the reports record cpu_flags_known: false
)

REPORTS: dict[str, dict[str, Any]] = {
    "horizon-small": {
        "path": "docs/research/phase-3/validation-horizon-small.json",
        "verdict": "passed",
        "version": 1,
        "fingerprint": "0f82f033a0dbd9d90406189266704635bd00b5e7939bebb382401d4acd570c2c",
        "revision": "2efc2ed5abecd21eb45c2506d231a65d6e392b85",
        "sha256": {
            "model.safetensors": "a23196c117baf414b4b8abd138c5f5656e728877c0bdb2775c361ee89df16deb",
            "tokenizer.json": "47834a7dbbb0c4324fe9569fe47955241594a9ee539c9e478755d6fbc51e5f46",
            "tokenizer_config.json": (
                "ea349495764b24570b4560fe2e4a557e5c0a47e6bce782c2409b1d6445cf8633"
            ),
            "special_tokens_map.json": (
                "baec30ea10906f16adb8c18af7a34023002c1746542612b8b41c9f09e1351351"
            ),
            "config.json": "d6264037c9aa4b3d821c1c9a0329572033adbdb622788ecca91c3636066d9622",
        },
    },
    "wolf-small": {
        "path": "docs/research/phase-3/validation-wolf-small.json",
        "verdict": "passed",
        "version": 1,
        "fingerprint": "f87218c9a2c2eaf2544f40f1b3f3295410e9f400d2487b2df8b3108937b014d2",
        "revision": "2484cc9a13550aa4f2c29b577ff3ef331dc6ba07",
        "sha256": {
            "model.safetensors": "7068ed317fa3bf165d2327e37b7e05df53e02584f2b4ecb1e6a6ac9942956f9a",
            "tokenizer.json": "609d8f4c067cd3950f88594c5a802616cea245823836ef5848ee4fc40aab5b6f",
            "tokenizer_config.json": (
                "14b147f2a4f939d9b12ab36e9633917040dd948fa78ce283b03402e4cf2c9cba"
            ),
            "special_tokens_map.json": (
                "7cf83385f6801f5a3af8cd6361a898b3d91975d12b5fd1a5230b0d39eeb42589"
            ),
            "config.json": "8717a09329fd5f7e8477b6fd6b32b553a89f8421d47b4f9b108f42a59389d0f8",
            "POOLING.json": "75da30216a0911d06b2270306cbbeb71ae6bf85f7a531c3fbaec95095e85d043",
        },
    },
    "pg2-22m": {
        "path": "docs/research/phase-3/validation-pg2-22m-authenticated.json",
        "verdict": "failed",
        "version": 1,  # measured at profile version 1; the hash change bumped it to 2
        "fingerprint": "32787af537227ab5508e95be470fad93c1ec9148b48f6dc1da143366128048e6",
        "revision": "11614a155199674a0a95e6602d6ab0417b790ed0",
        "sha256": {
            "model.safetensors": "5120e30bcd536ce285345d9ec104bea6bd6e8f94365b99a340c764f417ea5fa1",
            "tokenizer.json": "6eb983352e73f1697b883a8c3f6b66bdfa336ab3d29dd3687f8316d0ff2789c1",
            "tokenizer_config.json": (
                "557b3d33d3f41b81ad769244e506549e98a1857d41dd58160aacd4d98d710b5a"
            ),
            "special_tokens_map.json": (
                "9463f61e1b109a8eb4688b829260d7c6b1e6dff04c98ff7269bb89e2b92369b9"
            ),
            "config.json": "1dc4742d04507072cafffb7235dc5dba5af9ba126f7a9830b95ed7ec00fd9104",
        },
    },
}


def test_validated_only_for_horizon_and_wolf() -> None:
    statuses = {p: REGISTRY.get(p).status for p in REGISTRY.profile_ids}
    assert statuses == {
        "horizon-small": EntryStatus.VALIDATED,
        "wolf-small": EntryStatus.VALIDATED,
        "pg2-22m": EntryStatus.CANDIDATE,
    }
    assert REGISTRY.default_profile == "wolf-small"
    assert REGISTRY.get(None) is REGISTRY.get("wolf-small")
    assert REGISTRY.get("pg2-22m").validation_report is None


@pytest.mark.parametrize("profile_id", PROMOTED)
def test_promoted_entry_is_pinned_to_the_exact_measured_stack(profile_id: str) -> None:
    entry = REGISTRY.get(profile_id)
    assert entry.platforms == {MEASURED.platform}
    assert entry.machines == {MEASURED.machine}
    assert entry.python == f"=={MEASURED.python}"
    pins = {dep.package: dep.specifier for dep in entry.dependencies}
    assert len(pins) == len(entry.dependencies)  # no duplicate package names
    assert set(pins) == set(GUARD_PACKAGES)  # every [guard] distribution is pinned
    assert pins == {name: f"=={version}" for name, version in MEASURED.packages.items()}
    for specifier in (entry.python, *pins.values()):
        assert [op for op, _ in parse_specifier(specifier)] == ["=="]  # one exact clause


@pytest.mark.parametrize("profile_id", PROMOTED)
def test_promoted_entry_cites_its_report_and_matches_it(profile_id: str) -> None:
    entry, report = REGISTRY.get(profile_id), REPORTS[profile_id]
    assert entry.validation_report == f"{report['path']}@{EVIDENCE_COMMIT}"
    assert EVIDENCE_COMMIT == "b7e3fef"
    assert report["verdict"] == "passed"
    profile = entry.profile
    # The promoted profile is exactly the one measured, unchanged since.
    assert (profile.version, profile.fingerprint(), profile.revision) == (
        report["version"],
        report["fingerprint"],
        report["revision"],
    )
    assert {f.path: f.sha256 for f in profile.files} == report["sha256"]


def test_pg2_hashes_match_its_report_but_it_stays_a_candidate() -> None:
    entry, report = REGISTRY.get("pg2-22m"), REPORTS["pg2-22m"]
    assert report["verdict"] == "failed"
    assert entry.profile.revision == report["revision"]
    assert {f.path: f.sha256 for f in entry.profile.files} == report["sha256"]
    assert entry.status is EntryStatus.CANDIDATE


@pytest.mark.parametrize("profile_id", sorted(REPORTS))
def test_transcribed_values_match_the_committed_report(profile_id: str) -> None:
    expected = REPORTS[profile_id]
    path = ROOT / expected["path"]
    if not path.is_file():  # reports land on phase-3/integration in 614f286
        pytest.skip(f"{expected['path']} is not in this checkout")
    report = json.loads(path.read_text(encoding="utf-8"))
    assert report["verdict"] == expected["verdict"]
    assert report["profile"] == {
        "id": profile_id,
        "version": expected["version"],
        "fingerprint": expected["fingerprint"],
    }
    assert report["revision"] == expected["revision"]
    assert {f["path"]: f["sha256"] for f in report["files"]} == expected["sha256"]
    environment = report["environment"]
    assert (environment["platform"], environment["machine"], environment["python"]) == (
        MEASURED.platform,
        MEASURED.machine,
        MEASURED.python,
    )
    assert environment["packages"] == dict(MEASURED.packages)


@pytest.mark.parametrize("profile_id", PROMOTED)
@pytest.mark.parametrize("torch", ["2.15.0", "2.15.0+cpu"])
def test_promoted_entry_loads_on_the_measured_stack(profile_id: str, torch: str) -> None:
    env = replace(MEASURED, packages={**MEASURED.packages, "torch": torch})
    assert REGISTRY.require_loadable(profile_id, env, production=True).status is (
        EntryStatus.VALIDATED
    )


_OFF_STACK = [
    pytest.param({"python": "3.12.7"}, "Python", id="python-3.12.7"),
    pytest.param({"python": "3.12.5"}, "Python", id="python-3.12.5"),
    pytest.param({"python": "3.11.9"}, "Python", id="python-3.11"),
    pytest.param({"python": "3.13.0"}, "Python", id="python-3.13"),
    pytest.param({"platform": "linux"}, "platform", id="linux"),
    pytest.param({"platform": "darwin"}, "platform", id="darwin"),
    pytest.param({"machine": "arm64"}, "CPU architecture", id="arm64"),
    *(
        pytest.param({"packages": {name: version}}, name, id=f"{name}-{version}")
        for name, version in (
            ("torch", "2.15.1"),
            ("torch", "2.14.0"),
            ("transformers", "5.23.1"),
            ("transformers", "5.22.0"),
            ("tokenizers", "0.23.4"),
            ("safetensors", "0.8.1"),
            ("huggingface-hub", "2.4.1"),
            ("huggingface-hub", "2.5.0"),
            ("transformers", "5.23.0rc1"),
        )
    ),
    *(
        pytest.param({"packages": {name: None}}, f"{name} is not installed", id=f"no-{name}")
        for name in GUARD_PACKAGES
    ),
]


def _off_stack(change: dict[str, Any]) -> Environment:
    packages = {**MEASURED.packages, **change.pop("packages", {})}
    return replace(MEASURED, packages=packages, **change)


@pytest.mark.parametrize("profile_id", PROMOTED)
@pytest.mark.parametrize(("change", "message"), _OFF_STACK)
def test_promoted_entry_is_refused_off_the_measured_stack(
    profile_id: str, change: dict[str, Any], message: str
) -> None:
    env = _off_stack(dict(change))
    with pytest.raises(UnsupportedEnvironmentError, match=message):
        REGISTRY.require_loadable(profile_id, env, production=True)
    with pytest.raises(UnsupportedEnvironmentError, match=message):
        open_guard(GuardSettings(profile=profile_id), env=env, models_dir=Path("unused"))


def test_open_guard_refuses_pg2_even_on_the_measured_stack(tmp_path: Path) -> None:
    with pytest.raises(NotValidatedError):
        open_guard(GuardSettings(profile="pg2-22m"), env=MEASURED, models_dir=tmp_path)


@pytest.mark.parametrize("profile_id", sorted(REPORTS))
def test_open_guard_refuses_every_candidate(profile_id: str, tmp_path: Path) -> None:
    # Demote each real entry: whatever its data, a candidate never reaches production loading.
    entries = [
        REGISTRY.get(p).model_copy(update={"status": EntryStatus.CANDIDATE})
        if p == profile_id
        else REGISTRY.get(p)
        for p in REGISTRY.profile_ids
    ]
    registry = Registry(entries, default_profile="horizon-small")
    with pytest.raises(NotValidatedError):
        open_guard(
            GuardSettings(profile=profile_id), registry=registry, env=MEASURED, models_dir=tmp_path
        )
