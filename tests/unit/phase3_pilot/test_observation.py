"""Observation-only scoring of named candidates (P3-05e): validation-only registry path, hash
verification, a label on every row, and no route from the product CLI or ``open_guard``."""

import ast
import asyncio
import importlib.util
import json
import sys
from pathlib import Path

import pytest

from mcp_security_proxy.cli import main as product_main
from mcp_security_proxy.core import ContentCategory, GuardSettings, GuardUnavailableError
from mcp_security_proxy.guard import StubGuard
from mcp_security_proxy.guard.artifacts import check_files, write_manifest
from mcp_security_proxy.guard.loading import open_guard
from mcp_security_proxy.guard.registry import (
    REGISTRY,
    EntryStatus,
    NotValidatedError,
    UnknownProfileError,
    UnsupportedEnvironmentError,
)
from scripts.phase3_pilot import cli, observation
from scripts.phase3_pilot.corpus import load_corpus
from scripts.phase3_pilot.observation import (
    OBSERVATION_LABEL,
    NotACandidateError,
    open_observation_guard,
)

ROOT = Path(__file__).resolve().parents[3]
_path = ROOT / "tests/unit/guard/guard_fakes.py"
_spec = importlib.util.spec_from_file_location("observation_guard_fakes", _path)
assert _spec is not None
assert _spec.loader is not None
fakes = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = fakes
_spec.loader.exec_module(fakes)


class FakeLocal(StubGuard):
    def __init__(self, fail_after=None):
        super().__init__()
        self.fail_after = fail_after
        self.count = 0

    def start(self):
        pass

    def close(self, timeout):
        pass

    async def classify(self, texts, category):
        self.count += 1
        if self.fail_after is not None and self.count > self.fail_after:
            raise GuardUnavailableError("fixture failure")
        return await super().classify(texts, category)


def _installed(tmp_path, status):
    registry = fakes.synthetic_registry(status)
    directory = fakes.install(tmp_path, registry)
    profile = registry.get(None).profile
    write_manifest(profile, directory, check_files(profile, directory, hashes=True))
    return registry, directory


def test_candidate_scores_hash_verified_while_open_guard_still_refuses(monkeypatch, tmp_path):
    registry, _ = _installed(tmp_path, EntryStatus.CANDIDATE)
    with asyncio.Runner() as runner:
        runner.get_loop()  # Windows builds a local socketpair for the loop before the blocker
        with fakes.no_network_no_runtime(monkeypatch) as blocked:
            with pytest.raises(NotValidatedError):
                open_guard(
                    GuardSettings(), registry=registry, env=fakes.GOOD_ENV, models_dir=tmp_path
                )
            guard = open_observation_guard(
                "horizon-small",
                registry=registry,
                env=fakes.GOOD_ENV,
                models_dir=tmp_path,
                backend_factory=lambda profile, directory: fakes.ProbeBackend(),
            )
            assert guard.config_id == registry.get(None).config_id

            async def scenario():
                guard.start()
                await asyncio.wait_for(guard.wait_ready(), 5)
                return await guard.classify(["hello"], ContentCategory.TOOL_RESULT)

            try:
                assert runner.run(scenario()).score < 0.05
            finally:
                guard.close(5)
    assert blocked.attempts == []


def test_tampered_candidate_file_fails_before_the_backend_loads(tmp_path):
    registry, directory = _installed(tmp_path, EntryStatus.CANDIDATE)
    (directory / "model.safetensors").write_bytes(b"X" * len(fakes.FILES["model.safetensors"]))

    def backend(*args):
        pytest.fail("a mismatched candidate must never load")

    guard = open_observation_guard(
        "horizon-small",
        registry=registry,
        env=fakes.GOOD_ENV,
        models_dir=tmp_path,
        backend_factory=backend,
    )

    async def scenario():
        guard.start()
        await asyncio.wait_for(guard.wait_ready(), 5)

    try:
        with pytest.raises(GuardUnavailableError):
            asyncio.run(scenario())
    finally:
        guard.close(5)


def test_observation_refuses_validated_unknown_and_unsupported(tmp_path):
    validated, _ = _installed(tmp_path / "v", EntryStatus.VALIDATED)
    with pytest.raises(NotACandidateError):
        open_observation_guard(
            "horizon-small", registry=validated, env=fakes.GOOD_ENV, models_dir=tmp_path / "v"
        )
    with pytest.raises(UnknownProfileError):
        open_observation_guard("stub", env=fakes.GOOD_ENV, models_dir=tmp_path)
    candidate, _ = _installed(tmp_path / "c", EntryStatus.CANDIDATE)
    no_runtime = fakes.GOOD_ENV.__class__(platform="linux", machine="x86_64", python="3.12.6")
    with pytest.raises(UnsupportedEnvironmentError):
        open_observation_guard(
            "horizon-small", registry=candidate, env=no_runtime, models_dir=tmp_path / "c"
        )


def _args(tmp_path, kind, *extra):
    return cli.parser(kind).parse_args(
        ["--profiles", "pg2-22m", "--output", str(tmp_path / "r.json"), *extra]
    )


@pytest.mark.parametrize("kind", ["pilot", "benchmark"])
def test_child_labels_every_observed_row(monkeypatch, tmp_path, kind):
    opened = []

    def observe(profile_id, **kwargs):
        opened.append((profile_id, kwargs))
        return FakeLocal()

    monkeypatch.setattr(cli, "open_observation_guard", observe)
    monkeypatch.setattr(cli, "open_guard", lambda *a, **kw: pytest.fail("production path used"))
    report = cli.child_run(kind, _args(tmp_path, kind, "--observe-candidates", "pg2-22m"))
    assert report["status"] == "succeeded", report.get("error")
    assert opened == [("pg2-22m", {"models_dir": None})]
    assert report["registry_label"] == OBSERVATION_LABEL
    assert report["registry_entry"]["status"] == "candidate"
    assert report["rows"]
    assert {row["registry_label"] for row in report["rows"]} == {OBSERVATION_LABEL}
    assert f"pg2-22m ({OBSERVATION_LABEL}): succeeded" in cli.readable(
        {"kind": kind, "models": [report]}
    )


def test_partial_rows_of_a_failed_observation_are_labelled(monkeypatch, tmp_path):
    monkeypatch.setattr(cli, "open_observation_guard", lambda *a, **kw: FakeLocal(fail_after=3))
    report = cli.child_run("pilot", _args(tmp_path, "pilot", "--observe-candidates", "pg2-22m"))
    assert report["status"] == "failed"
    assert report["metrics"] is None
    assert len(report["rows"]) == 3  # warm-up call, two scored rows, one unavailable row
    assert {row["registry_label"] for row in report["rows"]} == {OBSERVATION_LABEL}


def test_unnamed_candidate_still_meets_open_guard_refusal(tmp_path):
    report = cli.child_run("pilot", _args(tmp_path, "pilot"))
    assert report["status"] == "failed"
    assert report["error"]["type"] == "NotValidatedError"
    assert report["registry_label"] == "validated"  # requested production path, refused


@pytest.mark.parametrize(
    ("profiles", "observe"),
    [
        (["pg2-22m"], ["wolf-small"]),  # not in --profiles
        (["nope"], ["nope"]),  # unknown
        (["horizon-small"], ["horizon-small"]),  # validated
    ],
)
def test_parent_rejects_bad_observe_candidates(monkeypatch, tmp_path, profiles, observe):
    monkeypatch.setattr(cli, "REGISTRY", fakes.synthetic_registry(EntryStatus.VALIDATED))
    monkeypatch.setattr(cli, "run_isolated", lambda *a, **kw: pytest.fail("child started"))
    argv = ["--profiles", *profiles, "--observe-candidates", *observe]
    with pytest.raises(SystemExit) as info:
        cli.main("pilot", [*argv, "--output", str(tmp_path / "r.json")])
    assert info.value.code == 2


def _parent(monkeypatch, tmp_path, label_rows):
    examples, _, hashes = load_corpus()
    calls = []

    def child(module, argv, *, timeout):
        calls.append(argv)
        observed = "--observe-candidates" in argv
        label = OBSERVATION_LABEL if observed else "validated"
        row = {"registry_label": label} if label_rows else {}
        return {
            "status": "succeeded",
            "registry_label": label,
            "rows": [row],
            "metrics": {},
            "hashes": hashes,
            "ordered_ids": [e.id for e in examples],
            "cold_load_ms": 1.0,
            "peak_process_memory": {"bytes": None},
        }

    monkeypatch.setattr(cli, "run_isolated", child)
    output = tmp_path / "r.json"
    argv = ["--profiles", "horizon-small", "pg2-22m", "--observe-candidates", "pg2-22m"]
    code = cli.main("pilot", [*argv, "--output", str(output)])
    return code, calls, json.loads(output.read_text()), output.with_suffix(".txt").read_text()


def test_parent_passes_the_flag_only_for_observed_profiles(monkeypatch, tmp_path):
    code, calls, report, summary = _parent(monkeypatch, tmp_path, label_rows=True)
    assert code == 0
    assert "--observe-candidates" not in calls[0]
    assert calls[1][calls[1].index("--observe-candidates") + 1] == "pg2-22m"
    assert [m["registry_label"] for m in report["models"]] == ["validated", OBSERVATION_LABEL]
    assert f"pg2-22m ({OBSERVATION_LABEL}): succeeded" in summary
    assert "horizon-small (validated): succeeded" in summary
    assert "observation.py" in report["runner_sha256"]


def test_parent_fails_a_model_whose_rows_are_unlabelled(monkeypatch, tmp_path):
    code, _, report, _ = _parent(monkeypatch, tmp_path, label_rows=False)
    assert code == 1
    assert {m["error"]["type"] for m in report["models"]} == {"LabelMismatch"}
    assert all(m["metrics"] is None for m in report["models"])


def _package_files():
    return sorted((ROOT / "src/mcp_security_proxy").rglob("*.py"))


def test_package_never_imports_the_pilot_scripts():
    for path in _package_files():
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            names = []
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                names = [node.module]
            assert not any(name.split(".")[0] == "scripts" for name in names), path


def test_only_guard_validate_uses_the_validation_only_path():
    users = set()
    for path in _package_files():
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if (
                isinstance(node, ast.keyword)
                and node.arg == "production"
                and isinstance(node.value, ast.Constant)
                and node.value.value is False
            ):
                users.add(path.relative_to(ROOT).as_posix())
    assert users == {"src/mcp_security_proxy/guard/validate.py"}


@pytest.mark.parametrize("argv", [["--help"], ["run", "--help"], ["guard", "--help"]])
def test_product_cli_offers_no_observation_option(argv, capsys):
    with pytest.raises(SystemExit) as info:
        product_main(argv)
    assert info.value.code == 0
    out = capsys.readouterr().out.lower()
    assert "observ" not in out
    assert "candidate" not in out


def test_real_registry_pg2_is_only_observable(tmp_path):
    assert REGISTRY.get("pg2-22m").status is EntryStatus.CANDIDATE
    with pytest.raises(NotValidatedError):
        open_guard(GuardSettings(profile="pg2-22m"), models_dir=tmp_path)
    assert observation.registry_label(True) == "candidate, observation only"
