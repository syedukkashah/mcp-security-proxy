"""All planned model identities remain in collection, independently marked as unavailable."""

import builtins
import importlib.util
import socket
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from mcp_security_proxy.guard.artifacts import FileCheck, FileState
from mcp_security_proxy.guard.registry import EntryStatus

PLANNED = ("pg2-22m", "horizon-small", "wolf-small")


@pytest.fixture
def smoke_tests(monkeypatch):
    monkeypatch.delenv("MCP_GUARD_PILOT_MODELS", raising=False)
    original_import = builtins.__import__

    def no_runtime(name, *args, **kwargs):
        if name.split(".")[0] in {"torch", "transformers", "tokenizers", "safetensors"}:
            pytest.fail(f"collection imported a heavy runtime: {name}")
        return original_import(name, *args, **kwargs)

    def no_network(*args, **kwargs):
        pytest.fail("availability attempted network access")

    monkeypatch.setattr(builtins, "__import__", no_runtime)
    monkeypatch.setattr(socket.socket, "connect", no_network)
    monkeypatch.setattr(socket, "create_connection", no_network)
    monkeypatch.setattr(socket, "getaddrinfo", no_network)
    path = Path(__file__).resolve().parents[1] / "guard/test_guard_pilot_models.py"
    spec = importlib.util.spec_from_file_location("pilot_model_collection", path)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, spec.name, module)
    spec.loader.exec_module(module)
    monkeypatch.setattr(module, "open_guard", lambda *a, **kw: pytest.fail("inference attempted"))
    return module


def skip_reasons(parameters):
    assert [p.values for p in parameters] == [(key,) for key in PLANNED]
    assert [p.id for p in parameters] == list(PLANNED)
    return {
        p.id: next((m.kwargs["reason"] for m in p.marks if m.name == "skip"), None)
        for p in parameters
    }


def fake_entries(module, monkeypatch, tmp_path, *, candidates=(), ready=()):
    entries = {
        key: SimpleNamespace(
            status=EntryStatus.CANDIDATE if key in candidates else EntryStatus.VALIDATED,
            profile=SimpleNamespace(profile_id=key, revision="a" * 40),
        )
        for key in PLANNED
    }
    monkeypatch.setattr(module, "REGISTRY", SimpleNamespace(get=entries.__getitem__))
    monkeypatch.setattr(module, "default_models_dir", lambda: tmp_path)
    monkeypatch.setattr(module.importlib.util, "find_spec", lambda name: object())

    def checks(profile, directory, *, hashes):
        assert hashes is False
        assert directory == tmp_path / profile.profile_id / profile.revision
        return (
            FileCheck(
                "model.safetensors",
                FileState.PRESENT if profile.profile_id in ready else FileState.MISSING,
            ),
        )

    monkeypatch.setattr(module, "check_files", checks)


def test_opt_out_keeps_three_separate_identities_without_dependency_or_file_checks(
    smoke_tests, monkeypatch
):
    def unexpected(*a, **kw):
        pytest.fail("opted-out collection must not inspect dependencies, registry or local models")

    monkeypatch.setattr(smoke_tests.importlib.util, "find_spec", unexpected)
    monkeypatch.setattr(smoke_tests, "check_files", unexpected)
    reasons = skip_reasons(smoke_tests.profile_parameters())
    assert all(reason.startswith(f"{key}: opt in") for key, reason in reasons.items())
    assert skip_reasons(smoke_tests.PROFILES) == reasons


def test_only_horizon_ready_keeps_pg2_and_wolf_as_individual_missing_file_skips(
    smoke_tests,
    monkeypatch,
    tmp_path,
):
    monkeypatch.setenv("MCP_GUARD_PILOT_MODELS", "1")
    fake_entries(smoke_tests, monkeypatch, tmp_path, ready=("horizon-small",))
    reasons = skip_reasons(smoke_tests.profile_parameters())
    assert reasons["horizon-small"] is None
    assert (
        reasons["pg2-22m"] == "pg2-22m: missing or invalid local files: model.safetensors (missing)"
    )
    assert (
        reasons["wolf-small"]
        == "wolf-small: missing or invalid local files: model.safetensors (missing)"
    )


def test_none_ready_preserves_candidates_and_missing_files_separately(
    smoke_tests, monkeypatch, tmp_path
):
    monkeypatch.setenv("MCP_GUARD_PILOT_MODELS", "1")
    fake_entries(smoke_tests, monkeypatch, tmp_path, candidates=("pg2-22m", "wolf-small"))
    reasons = skip_reasons(smoke_tests.profile_parameters())
    assert "candidate" in reasons["pg2-22m"]
    assert "missing or invalid local files" in reasons["horizon-small"]
    assert "candidate" in reasons["wolf-small"]


def test_missing_dependencies_get_a_reason_for_every_profile(smoke_tests, monkeypatch, tmp_path):
    monkeypatch.setenv("MCP_GUARD_PILOT_MODELS", "1")
    fake_entries(smoke_tests, monkeypatch, tmp_path)
    monkeypatch.setattr(smoke_tests.importlib.util, "find_spec", lambda name: None)
    reasons = skip_reasons(smoke_tests.profile_parameters())
    for key, reason in reasons.items():
        assert (
            reason == f"{key}: missing dependencies: torch, transformers, tokenizers, safetensors"
        )
