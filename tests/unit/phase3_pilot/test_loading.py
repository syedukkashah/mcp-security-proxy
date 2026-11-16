"""Runner failures through the actual production loader with tiny registered fake artifacts."""

import asyncio
import importlib.util
import sys
from dataclasses import replace
from pathlib import Path

import pytest

from mcp_security_proxy.guard.artifacts import check_files, write_manifest
from mcp_security_proxy.guard.loading import open_guard
from mcp_security_proxy.guard.registry import EntryStatus
from scripts.phase3_pilot import cli

_path = Path(__file__).resolve().parents[1] / "guard/guard_fakes.py"
_spec = importlib.util.spec_from_file_location("pilot_guard_fakes", _path)
assert _spec is not None
assert _spec.loader is not None
fakes = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = fakes
_spec.loader.exec_module(fakes)


@pytest.mark.parametrize("failure", ["hash", "missing_dependency", "candidate"])
def test_loader_refusal_reaches_model_report(monkeypatch, tmp_path, failure):
    registry = fakes.synthetic_registry(
        EntryStatus.CANDIDATE if failure == "candidate" else EntryStatus.VALIDATED
    )
    directory = fakes.install(tmp_path, registry)
    profile = registry.get(None).profile
    write_manifest(profile, directory, check_files(profile, directory, hashes=True))
    env = fakes.GOOD_ENV
    if failure == "hash":
        # Correct size, incorrect bytes: failure must occur before backend loading.
        (directory / "model.safetensors").write_bytes(b"X" * len(fakes.FILES["model.safetensors"]))
    elif failure == "missing_dependency":
        env = replace(env, packages={})

    def backend(*args):
        pytest.fail("backend must not load mismatched files or missing dependencies")

    def factory(settings, **kwargs):
        return open_guard(
            settings, registry=registry, env=env, backend_factory=backend, models_dir=tmp_path
        )

    monkeypatch.setattr(cli, "open_guard", factory)
    args = cli.parser("pilot").parse_args(
        ["--profiles", "horizon-small", "--output", "unused.json"]
    )
    # Windows asyncio builds a local socketpair when creating its loop. Build it before
    # the network blocker; model loading/inference then runs with all external access refused.
    with asyncio.Runner() as runner:
        runner.get_loop()
        monkeypatch.setattr(cli.asyncio, "run", runner.run)
        with fakes.no_network_no_runtime(monkeypatch) as blocked:
            report = cli.child_run("pilot", args)
    assert blocked.attempts == []
    assert report["status"] == "failed"
    assert report["metrics"] is None
    assert (
        report["error"]["type"]
        == {
            "hash": "GuardUnavailableError",
            "missing_dependency": "UnsupportedEnvironmentError",
            "candidate": "NotValidatedError",
        }[failure]
    )
