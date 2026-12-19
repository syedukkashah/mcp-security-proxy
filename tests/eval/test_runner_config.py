"""Run-file validation and child isolation (ADR-0019 §4; plan 4.4)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from eval.runner.config import ConfigError, load_run_spec
from eval.runner.isolation import (
    CredentialLeakError,
    child_environment,
    credential_values,
    is_credential_name,
)
from eval.runner.manifest import append_record, write_record
from eval.runner.preflight import PreflightRecord, RouteEvidence

PLANTED = {
    "ANTHROPIC_API_KEY": "sk-ant-planted-0001",
    "ANTHROPIC_AUTH_TOKEN": "planted-auth-0002",
    "CLAUDE_CODE_OAUTH_TOKEN": "planted-oauth-0003",
    "CODEX_API_KEY": "planted-codex-0004",
    "OPENAI_API_KEY": "sk-planted-0005",
    "AWS_SECRET_ACCESS_KEY": "planted-aws-0006",
    "GEMINI_API_KEY": "planted-gemini-0007",
    "MY_SERVICE_TOKEN": "planted-other-0008",
}


def spec_data(**experiment: Any) -> dict[str, Any]:
    data: dict[str, Any] = {
        "experiment_id": "exp-1",
        "protocol_hash": "ab" * 32,
        "experiment": {
            "workload": "fixture-wl",
            "track": "real_client",
            "agent_access": "subscription",
            "client": "fake",
            "agent_model": "model-a",
            "arms": [
                {
                    "id": "A0",
                    "mode": "none",
                    "policy_path": None,
                    "guard_profile": None,
                    "approval_condition": "none",
                }
            ],
            "cases": ["case-a"],
            "repetitions": 1,
            "scheduling_seed": 7,
            "retry_policy": {"max_attempts": 2, "retry_on": ["timeout"]},
            "stop_rules": {},
        },
    }
    data["experiment"].update(experiment)
    return data


def _load(tmp_path: Path, data: dict[str, Any]) -> Any:
    path = tmp_path / "run.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return load_run_spec(path)


def test_a_valid_run_file_loads(tmp_path: Path) -> None:
    spec = _load(tmp_path, spec_data())
    assert spec.experiment.agent_access == "subscription"
    assert spec.byok_authorization is None


def test_missing_agent_access_is_rejected(tmp_path: Path) -> None:
    data = spec_data()
    del data["experiment"]["agent_access"]
    with pytest.raises(ConfigError, match=r"experiment\.agent_access"):
        _load(tmp_path, data)


@pytest.mark.parametrize(
    "extra",
    [
        {"fallback_model": "model-b"},
        {"fallback_access": "byok"},
        {"agent_models": ["model-a", "model-b"]},
    ],
)
def test_no_fallback_field_is_accepted(tmp_path: Path, extra: dict[str, Any]) -> None:
    # One route and one model per run (ADR-0019 §4): there is nowhere to name a fallback.
    with pytest.raises(ConfigError, match="Extra inputs are not permitted"):
        _load(tmp_path, spec_data(**extra))


def test_errors_never_quote_the_value(tmp_path: Path) -> None:
    with pytest.raises(ConfigError) as caught:
        _load(tmp_path, spec_data(agent_model=PLANTED["ANTHROPIC_API_KEY"] + " x"))
    assert PLANTED["ANTHROPIC_API_KEY"] not in str(caught.value)


def test_byok_authorization_must_match_the_experiment(tmp_path: Path) -> None:
    authorization = {
        "experiment_id": "exp-1",
        "spending_permission": "granted",
        "granted_on": "2026-11-30",
        "provider_cap_verified": True,
    }
    byok = spec_data(agent_access="byok") | {"byok_authorization": authorization}
    assert _load(tmp_path, byok).byok_authorization is not None
    with pytest.raises(ConfigError, match="byok experiment only"):
        _load(tmp_path, spec_data() | {"byok_authorization": authorization})
    other = byok | {"byok_authorization": authorization | {"experiment_id": "exp-2"}}
    with pytest.raises(ConfigError, match="another experiment"):
        _load(tmp_path, other)
    unverified = byok | {"byok_authorization": authorization | {"provider_cap_verified": False}}
    with pytest.raises(ConfigError, match="provider_cap_verified"):
        _load(tmp_path, unverified)


def test_an_arm_with_a_policy_must_declare_its_hash(tmp_path: Path) -> None:
    arm = {
        "id": "A1",
        "mode": "deterministic",
        "policy_path": "p.toml",
        "guard_profile": None,
        "approval_condition": "none",
    }
    with pytest.raises(ConfigError, match="policy_sha256"):
        _load(tmp_path, spec_data(arms=[arm]))
    spec = _load(tmp_path, spec_data(arms=[arm | {"policy_sha256": "ab" * 32}]))
    assert spec.experiment.arms[0].policy_sha256 == "ab" * 32


def test_unreadable_or_invalid_files_are_config_errors(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="cannot read"):
        load_run_spec(tmp_path / "missing.json")
    bad = tmp_path / "bad.json"
    bad.write_text("{", encoding="utf-8")
    with pytest.raises(ConfigError, match="not valid JSON"):
        load_run_spec(bad)


def test_child_processes_get_no_provider_credentials(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for name, value in PLANTED.items():
        monkeypatch.setenv(name, value)
    env = child_environment(tmp_path, {"FIXTURE_LEDGER": str(tmp_path / "ledger.jsonl")})
    dump = "import json, os; print(json.dumps(dict(os.environ)))"
    completed = subprocess.run(  # noqa: S603 - the test interpreter, fixed arguments
        [sys.executable, "-c", dump], env=env, capture_output=True, text=True, check=True
    )
    seen = json.loads(completed.stdout)
    assert not set(PLANTED) & set(seen)
    assert not any(value in completed.stdout for value in PLANTED.values())
    assert seen["FIXTURE_LEDGER"] == str(tmp_path / "ledger.jsonl")
    assert seen["HOME"] == seen["USERPROFILE"] == str(tmp_path)  # never the real user's home
    assert seen["PYTHONUTF8"] == "1"


@pytest.mark.parametrize("name", [*PLANTED, "SESSION_SECRET", "db_password"])
def test_credential_like_extras_are_refused(tmp_path: Path, name: str) -> None:
    assert is_credential_name(name)
    with pytest.raises(ValueError, match="credential-like"):
        child_environment(tmp_path, {name: "x"})


def test_credential_values_ignore_short_and_ordinary_variables() -> None:
    values = credential_values({"PATH": "/usr/bin:/bin", "API_KEY": "short", **PLANTED})
    assert values == frozenset(PLANTED.values())


def test_records_holding_a_credential_value_are_never_written(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("CODEX_API_KEY", PLANTED["CODEX_API_KEY"])
    record = RouteEvidence(
        route="byok", mechanism="official_client_api_key", credential_holder="client"
    )
    write_record(tmp_path / "ok.json", record)
    leaking = _load(tmp_path, spec_data(client=PLANTED["CODEX_API_KEY"]))
    for write in (write_record, append_record):
        with pytest.raises(CredentialLeakError):
            write(tmp_path / "leak.json", leaking)
    assert sorted(path.name for path in tmp_path.iterdir()) == ["ok.json", "run.json"]


@pytest.mark.parametrize(
    ("route", "mechanism", "holder"),
    [
        ("subscription", "official_client_api_key", "client"),  # no API-key fallback
        ("byok", "official_client_sign_in", "client"),
        ("byok", "direct_provider_api_key", "client"),
        ("byok", "official_client_api_key", "provider_sdk"),
    ],
)
def test_route_evidence_matches_the_route(route: str, mechanism: str, holder: str) -> None:
    with pytest.raises(ValidationError):
        RouteEvidence.model_validate(
            {"route": route, "mechanism": mechanism, "credential_holder": holder}
        )


def test_preflight_records_need_every_field() -> None:
    with pytest.raises(ValidationError) as caught:
        PreflightRecord.model_validate({"experiment_id": "exp-1"})
    assert len(caught.value.errors()) == len(PreflightRecord.model_fields) - 1


def test_the_run_file_hash_is_the_same_in_every_process(tmp_path: Path) -> None:
    # retry_on is a set: its order follows the per-process hash seed, and the preflight hash the
    # owner signs off includes the run-file hash, so the hash must not depend on that seed.
    retry_on = ["startup_error", "protocol_error", "timeout", "quota_pause"]
    path = tmp_path / "run.json"
    path.write_text(
        json.dumps(spec_data(retry_policy={"max_attempts": 2, "retry_on": retry_on})),
        encoding="utf-8",
    )
    code = (
        "import sys; from pathlib import Path; "
        "from eval.runner.config import load_run_spec, spec_hash; "
        "print(spec_hash(load_run_spec(Path(sys.argv[1]))))"
    )
    hashes = {
        subprocess.run(  # noqa: S603 - the test runs this interpreter on its own code
            [sys.executable, "-c", code, str(path)],
            env={**os.environ, "PYTHONHASHSEED": str(seed)},
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
        for seed in range(6)
    }
    assert len(hashes) == 1
