"""Registry refusals, config IDs and known-bad combinations (generic mechanics; the promoted
entries themselves are covered in ``test_guard_promotion.py``)."""

from __future__ import annotations

import pytest
from guard_fakes import generic_entry
from pydantic import ValidationError

from mcp_security_proxy.guard import registry as registry_module
from mcp_security_proxy.guard.catalog import PROFILES
from mcp_security_proxy.guard.environment import Environment
from mcp_security_proxy.guard.profiles import HashSource
from mcp_security_proxy.guard.registry import (
    DEFAULT_PROFILE_PROVISIONAL,
    GUARD_DEPENDENCIES,
    REGISTRY,
    DependencyRange,
    EntryStatus,
    KnownBadCombination,
    KnownBadCombinationError,
    NotValidatedError,
    Precision,
    Registry,
    RegistryEntry,
    UnknownModelError,
    UnknownProfileError,
    UnsupportedEnvironmentError,
    WrongRevisionError,
)
from mcp_security_proxy.guard.windows import INPUT_ASSEMBLY_VERSION

GOOD_PACKAGES = {
    "torch": "2.15.0+cpu",
    "transformers": "5.23.0",
    "tokenizers": "0.23.3",
    "safetensors": "0.8.0",
}


def _env(**changes: object) -> Environment:
    values: dict[str, object] = {
        "platform": "linux",
        "machine": "x86_64",
        "python": "3.12.6",
        "packages": dict(GOOD_PACKAGES),
        "cpu_flags": frozenset({"avx2"}),
    }
    values.update(changes)
    return Environment(**values)  # type: ignore[arg-type]


def _validated(profile_id: str = "horizon-small", **changes: object) -> RegistryEntry:
    return generic_entry(
        REGISTRY.get(profile_id),
        **{"status": EntryStatus.VALIDATED, "validation_report": "report.json", **changes},
    )


def _registry(*entries: RegistryEntry, known_bad: tuple[KnownBadCombination, ...] = ()) -> Registry:
    return Registry(entries, default_profile="horizon-small", known_bad=known_bad)


def test_three_fp32_entries_with_an_ungated_provisional_default() -> None:
    assert REGISTRY.profile_ids == ("horizon-small", "pg2-22m", "wolf-small")
    assert REGISTRY.default_profile == "wolf-small"
    assert REGISTRY.get(None).profile.license.gated == "no"
    assert DEFAULT_PROFILE_PROVISIONAL
    assert {entry.precision for entry in (REGISTRY.get(p) for p in REGISTRY.profile_ids)} == {
        Precision.FP32
    }


def test_default_must_be_registered_and_ungated() -> None:
    with pytest.raises(ValueError, match="registered"):
        Registry([REGISTRY.get("wolf-small")], default_profile="horizon-small")
    with pytest.raises(ValueError, match="ungated"):
        Registry([REGISTRY.get("pg2-22m")], default_profile="pg2-22m")


def test_unknown_profile_is_refused() -> None:
    with pytest.raises(UnknownProfileError, match="unknown guard profile"):
        REGISTRY.require_loadable("stub", _env(), production=False)


def test_unknown_model_and_wrong_revision_are_refused() -> None:
    profile = PROFILES["wolf-small"]
    assert REGISTRY.entry_for_model(profile.model_id, profile.revision).profile == profile
    with pytest.raises(UnknownModelError):
        REGISTRY.entry_for_model("someone/else", profile.revision)
    with pytest.raises(WrongRevisionError):
        REGISTRY.entry_for_model(profile.model_id, "0" * 40)


def test_candidate_refused_in_production_but_accepted_for_validation() -> None:
    with pytest.raises(NotValidatedError, match="candidate"):
        REGISTRY.require_loadable("pg2-22m", _env(), production=True)
    entry = REGISTRY.require_loadable("pg2-22m", _env(), production=False)
    assert entry.status is EntryStatus.CANDIDATE


def test_validated_entry_loads_in_production() -> None:
    registry = _registry(_validated())
    assert registry.require_loadable(None, _env(), production=True).status is EntryStatus.VALIDATED


def test_validated_entry_needs_hashes_labels_and_a_report() -> None:
    # Every real profile now registers hashes and labels, so build each gap synthetically.
    validated = {
        **REGISTRY.get("pg2-22m").model_dump(),
        "status": "validated",
        "validation_report": "r",
    }
    files = validated["profile"]["files"]
    unhashed = [{**files[0], "sha256": None, "sha256_source": HashSource.UNKNOWN}, *files[1:]]
    with pytest.raises(ValidationError, match="SHA-256"):
        RegistryEntry.model_validate(
            {**validated, "profile": {**validated["profile"], "files": unhashed}}
        )
    with pytest.raises(ValidationError, match="label mapping"):
        RegistryEntry.model_validate(
            {**validated, "profile": {**validated["profile"], "labels": None}}
        )
    with pytest.raises(ValidationError, match="report"):
        RegistryEntry.model_validate({**validated, "validation_report": None})


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"platform": "freebsd"}, "platform"),
        ({"machine": "riscv64"}, "CPU architecture"),
        ({"python": "3.10.12"}, "Python"),
        ({"python": "3.14.0"}, "Python"),
        ({"packages": {**GOOD_PACKAGES, "torch": None}}, "torch is not installed"),
        ({"packages": {**GOOD_PACKAGES, "transformers": "4.57.0"}}, "transformers 4.57.0"),
        ({"packages": {**GOOD_PACKAGES, "transformers": "6.0.0"}}, "transformers 6.0.0"),
        ({"packages": {**GOOD_PACKAGES, "transformers": "5.24.0rc1"}}, "transformers"),
    ],
)
def test_unsupported_environment_is_refused(change: dict[str, object], message: str) -> None:
    registry = _registry(_validated())
    with pytest.raises(UnsupportedEnvironmentError, match=message):
        registry.require_loadable(None, _env(**change), production=True)


def test_required_cpu_flags() -> None:
    entry = _validated(required_cpu_flags=frozenset({"avx512_vnni"}))
    registry = _registry(entry)
    assert registry.environment_problems(entry, _env(cpu_flags=None)) == [
        "required CPU features cannot be read on this platform"
    ]
    assert registry.environment_problems(entry, _env()) == ["required CPU features are missing"]
    assert registry.environment_problems(entry, _env(cpu_flags=frozenset({"avx512_vnni"}))) == []


def test_known_bad_wolf_int8_on_x86_without_vnni_is_refused() -> None:
    wolf_int8 = generic_entry(REGISTRY.get("wolf-small"), precision=Precision.INT8_DYNAMIC)
    registry = Registry(
        [REGISTRY.get("horizon-small"), wolf_int8],
        default_profile="horizon-small",
        known_bad=REGISTRY.known_bad,
    )
    with pytest.raises(KnownBadCombinationError, match="VNNI"):
        registry.require_loadable("wolf-small", _env(), production=False)
    with pytest.raises(KnownBadCombinationError):  # unknown flags count as missing
        registry.require_loadable("wolf-small", _env(cpu_flags=None), production=False)
    with_vnni = _env(cpu_flags=frozenset({"avx512_vnni"}))
    assert registry.require_loadable("wolf-small", with_vnni, production=False) is wolf_int8
    assert registry.require_loadable("wolf-small", _env(machine="arm64"), production=False)
    # The registered FP32 entry does not match the rule.
    assert REGISTRY.known_bad_reasons(REGISTRY.get("wolf-small"), _env()) == []


def test_known_bad_rule_on_a_dependency_version() -> None:
    rule = KnownBadCombination(
        reason="transformers 5.20.0 breaks ModernBERT",
        dependency=DependencyRange(package="transformers", specifier="==5.20.0"),
    )
    registry = _registry(_validated(), known_bad=(rule,))
    bad = _env(packages={**GOOD_PACKAGES, "transformers": "5.20.0"})
    with pytest.raises(KnownBadCombinationError, match=r"5\.20\.0 breaks"):
        registry.require_loadable(None, bad, production=True)
    assert registry.require_loadable(None, _env(), production=True)


def test_config_id_changes_with_revision_hash_runtime_and_version() -> None:
    entry = REGISTRY.get("horizon-small")
    assert entry.config_id.startswith("horizon-small-v1-")
    assert entry.config_id == REGISTRY.get("horizon-small").config_id  # stable
    files = list(entry.profile.files)
    files[0] = files[0].model_copy(update={"sha256": "1" * 64})
    variants = [
        entry.profile.model_copy(update={"revision": "f" * 40}),
        entry.profile.model_copy(update={"files": tuple(files)}),
        entry.profile.model_copy(update={"version": 2}),
    ]
    ids = {entry.model_copy(update={"profile": profile}).config_id for profile in variants}
    ids.add(entry.model_copy(update={"precision": Precision.INT8_DYNAMIC}).config_id)
    ids.add(entry.model_copy(update={"dependencies": GUARD_DEPENDENCIES[:1]}).config_id)
    assert entry.config_id not in ids
    assert len(ids) == 5


# The config_id values every pilot file recorded before P3-09 (pilot README). Inspection records
# stored under them were scored with every string as its own document.
PRE_P3_09_CONFIG_IDS = {
    "horizon-small": "horizon-small-v1-04f0b01246585d0f8bd10d21",
    "wolf-small": "wolf-small-v1-2a43b2dd145f593863b22f55",
    "pg2-22m": "pg2-22m-v2-34e8f0febce01e270ddb556d",
}


@pytest.mark.parametrize("profile_id", sorted(PRE_P3_09_CONFIG_IDS))
def test_config_id_includes_the_input_assembly_version(
    monkeypatch: pytest.MonkeyPatch, profile_id: str
) -> None:
    entry = REGISTRY.get(profile_id)
    current = entry.config_id
    assert current != PRE_P3_09_CONFIG_IDS[profile_id]
    assert current.startswith(f"{profile_id}-v{entry.profile.version}-")
    monkeypatch.setattr(registry_module, "INPUT_ASSEMBLY_VERSION", INPUT_ASSEMBLY_VERSION + 1)
    assert entry.config_id != current
