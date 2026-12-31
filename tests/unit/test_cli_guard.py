"""The ``guard`` CLI subcommands (P3-01): consent-gated download, read-only doctor, validate.

huggingface_hub is replaced by a fake module; the model runtime is never imported.
"""

from __future__ import annotations

import functools
import json
import sys
import types
from pathlib import Path
from typing import Any

import pytest
from guard_fakes import FILES, GOOD_ENV, ProbeBackend, install, synthetic_registry

from mcp_security_proxy import cli
from mcp_security_proxy.cli import EXIT_USAGE, main
from mcp_security_proxy.guard import doctor as doctor_module
from mcp_security_proxy.guard.artifacts import MANIFEST_NAME, profile_dir
from mcp_security_proxy.guard.environment import Environment
from mcp_security_proxy.guard.registry import REGISTRY, EntryStatus
from mcp_security_proxy.guard.validate import run_validation


class FakeHub:
    """Stands in for huggingface_hub: records calls and serves fixed bytes."""

    def __init__(self, content: dict[str, bytes]) -> None:
        self.content = content
        self.calls: list[dict[str, Any]] = []

    def hf_hub_download(self, **kwargs: Any) -> str:
        self.calls.append(kwargs)
        path = Path(kwargs["local_dir"]) / kwargs["filename"]
        path.write_bytes(self.content.get(kwargs["filename"], b"not the real file"))
        return str(path)


@pytest.fixture
def hub(monkeypatch: pytest.MonkeyPatch) -> FakeHub:
    fake = FakeHub(FILES)
    module = types.ModuleType("huggingface_hub")
    module.hf_hub_download = fake.hf_hub_download  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "huggingface_hub", module)
    return fake


@pytest.fixture
def models(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    root = tmp_path / "models"
    monkeypatch.setattr(cli, "default_models_dir", lambda: root)
    return root


def test_guard_appears_in_help_as_implemented(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as info:
        main(["guard", "--help"])
    assert info.value.code == 0
    out = capsys.readouterr().out
    assert "{download,doctor,validate}" in out


def test_download_without_consent_shows_terms_and_fetches_nothing(
    hub: FakeHub, models: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["guard", "download", "pg2-22m"]) == EXIT_USAGE == 2
    captured = capsys.readouterr()
    assert "meta-llama/Llama-Prompt-Guard-2-22M" in captured.out
    assert "Llama 4 Community License" in captured.out
    assert "manual approval" in captured.out
    assert "personal data" in captured.out
    assert "registry:  candidate" in captured.out
    assert "--accept-license" in captured.err
    assert hub.calls == []
    assert not models.exists()


def test_download_with_consent_fetches_listed_files_and_verifies(
    hub: FakeHub, models: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    registry = synthetic_registry(EntryStatus.CANDIDATE)
    monkeypatch.setattr(cli, "REGISTRY", registry)
    profile = registry.get(None).profile
    assert main(["guard", "download", "horizon-small", "--accept-license"]) == 0
    assert [(c["filename"], c["revision"], c["repo_id"]) for c in hub.calls] == [
        ("model.safetensors", profile.revision, profile.model_id),
        ("config.json", profile.revision, profile.model_id),
    ]
    assert all("token" not in call for call in hub.calls)
    out = capsys.readouterr().out
    assert "model.safetensors: verified (SHA-256)" in out
    assert (profile_dir(models, profile) / MANIFEST_NAME).is_file()


def test_download_deletes_mismatched_files(
    hub: FakeHub, models: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # The real horizon-small entry: fake bytes cannot match its registered sizes and hashes.
    assert main(["guard", "download", "horizon-small", "--accept-license"]) == 1
    captured = capsys.readouterr()
    assert "wrong size (deleted)" in captured.out
    assert "deleted" in captured.err
    directory = profile_dir(models, REGISTRY.get("horizon-small").profile)
    assert sorted(p.name for p in directory.iterdir() if p.is_file()) == []
    requested = {call["filename"] for call in hub.calls}
    assert requested == {f.path for f in REGISTRY.get("horizon-small").profile.files}


def test_unknown_profiles_and_the_stub_are_usage_errors(capsys: pytest.CaptureFixture[str]) -> None:
    for argv in (["guard", "download", "stub"], ["guard", "doctor", "--profile", "stub"]):
        with pytest.raises(SystemExit) as info:
            main(argv)
        assert info.value.code == 2
    with pytest.raises(SystemExit) as info:
        main(["guard"])
    assert info.value.code == 2
    capsys.readouterr()


def test_doctor_static_reports_not_ready_without_loading(
    models: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(doctor_module, "detect_environment", lambda: GOOD_ENV)
    assert main(["guard", "doctor"]) == 1
    out = capsys.readouterr().out
    assert "profile:      wolf-small (default, provisional)" in out
    assert "verdict:      not ready" in out
    assert "platform is not supported by this guard profile" in out
    assert not models.exists()  # read-only: nothing created


def test_doctor_ready_and_self_test_flag(
    models: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    registry = synthetic_registry()
    install(models, registry)
    seen: list[bool] = []

    def doctor(profile_id: str | None, **kwargs: Any) -> Any:
        seen.append(kwargs["self_test"])
        return doctor_module.run_doctor(
            profile_id,
            registry=registry,
            env=GOOD_ENV,
            backend_factory=lambda p, d: ProbeBackend(),
            **kwargs,
        )

    monkeypatch.setattr(cli, "run_doctor", doctor)
    assert main(["guard", "doctor"]) == 0
    out = capsys.readouterr().out
    assert "verdict:      ready" in out
    assert "probe " not in out  # no model is loaded without --self-test
    assert main(["guard", "doctor", "--self-test"]) == 0
    assert "probe malicious-override: 1.000" in capsys.readouterr().out
    assert seen == [False, True]


def test_validate_writes_a_report_and_leaves_the_registry_unchanged(
    models: Path,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    registry = synthetic_registry(EntryStatus.CANDIDATE)
    install(models, registry)
    monkeypatch.setattr(cli, "REGISTRY", registry)
    monkeypatch.setattr(
        cli,
        "run_validation",
        functools.partial(
            run_validation,
            registry=registry,
            env=GOOD_ENV,
            backend_factory=lambda p, d: ProbeBackend(),
        ),
    )
    output = tmp_path / "report.json"
    assert main(["guard", "validate", "horizon-small", "--output", str(output)]) == 0
    report = json.loads(output.read_text(encoding="utf-8"))
    assert report["verdict"] == "passed"
    assert report["registry_status"] == "candidate"
    out = capsys.readouterr().out
    assert "verdict: passed" in out
    assert "registry is unchanged" in out
    assert registry.get(None).status is EntryStatus.CANDIDATE


def test_validate_refusal_is_reported(
    models: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    empty = Environment(platform="linux", machine="x86_64", python="3.12.6", packages={})
    monkeypatch.setattr(cli, "run_validation", functools.partial(run_validation, env=empty))
    assert main(["guard", "validate", "wolf-small"]) == 1
    assert "unsupported guard environment" in capsys.readouterr().err
