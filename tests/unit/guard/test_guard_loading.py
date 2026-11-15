"""Production loading (static checks, then hash verification on warm-up) and the
transformers adapter's load-time checks, all without torch."""

from __future__ import annotations

import asyncio
import hashlib
import sys
from collections.abc import Sequence
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from mcp_security_proxy.core import ContentCategory, GuardSettings, GuardUnavailableError
from mcp_security_proxy.guard.artifacts import ArtifactError, profile_dir
from mcp_security_proxy.guard.environment import Environment
from mcp_security_proxy.guard.loading import open_guard
from mcp_security_proxy.guard.profiles import HashSource, ModelFile, Profile
from mcp_security_proxy.guard.registry import (
    REGISTRY,
    EntryStatus,
    NotValidatedError,
    Registry,
    UnsupportedEnvironmentError,
)
from mcp_security_proxy.guard.runtime import ModelBackend
from mcp_security_proxy.guard.transformers_backend import (
    MSG_NO_RUNTIME,
    _check_config,
    derive_special_tokens,
    load_transformers_backend,
)

FILES = {"model.safetensors": b"weights", "config.json": b"{}"}
ENV = Environment(
    platform="linux",
    machine="x86_64",
    python="3.12.6",
    packages={
        "torch": "2.15.0",
        "transformers": "5.23.0",
        "tokenizers": "0.23.3",
        "safetensors": "0.8.0",
    },
)


class Backend(ModelBackend):
    def tokenize(self, text: str) -> list[int]:
        return [7] * len(text)

    def special_tokens(self) -> tuple[list[int], list[int]]:
        return [1], [2]

    def logits(self, input_ids: Sequence[int]) -> Sequence[float]:
        return [2.0, -2.0]


def _registry(status: EntryStatus = EntryStatus.VALIDATED) -> Registry:
    files = tuple(
        ModelFile(
            path=name,
            size=len(data),
            sha256=hashlib.sha256(data).hexdigest(),
            sha256_source=HashSource.FETCHED,
        )
        for name, data in FILES.items()
    )
    base = REGISTRY.get("horizon-small")
    entry = base.model_copy(
        update={
            "profile": base.profile.model_copy(update={"files": files}),
            "status": status,
            "validation_report": "reports/horizon-small.json",
        }
    )
    return Registry([entry], default_profile="horizon-small")


def _install(root: Path, registry: Registry, **override: bytes) -> Path:
    directory = profile_dir(root, registry.get(None).profile)
    directory.mkdir(parents=True)
    for name, data in {**FILES, **override}.items():
        (directory / name).write_bytes(data)
    return directory


def test_validated_entry_loads_in_the_background(tmp_path: Path) -> None:
    registry = _registry()
    _install(tmp_path, registry)
    calls: list[Path] = []

    def factory(profile: Profile, directory: Path) -> ModelBackend:
        calls.append(directory)
        return Backend()

    guard = open_guard(
        GuardSettings(max_pending=2), registry=registry, models_dir=tmp_path, env=ENV,
        backend_factory=factory,
    )  # fmt: skip
    assert calls == []  # nothing is loaded before start()
    assert guard.config_id == registry.get(None).config_id

    async def scenario() -> None:
        guard.start()
        await asyncio.wait_for(guard.wait_ready(), 5)
        result = await guard.classify(["hello"], ContentCategory.TOOL_RESULT)
        assert result.score < 0.05

    try:
        asyncio.run(scenario())
    finally:
        guard.close(5)
    assert calls == [profile_dir(tmp_path, registry.get(None).profile)]


def test_candidate_refuses_to_start(tmp_path: Path) -> None:
    registry = _registry(EntryStatus.CANDIDATE)
    _install(tmp_path, registry)
    with pytest.raises(NotValidatedError):
        open_guard(GuardSettings(), registry=registry, models_dir=tmp_path, env=ENV)
    with pytest.raises(NotValidatedError):  # the real registry: every entry is a candidate
        open_guard(GuardSettings(profile="wolf-small"), models_dir=tmp_path, env=ENV)


def test_missing_files_refuse_to_start(tmp_path: Path) -> None:
    with pytest.raises(ArtifactError, match="missing"):
        open_guard(GuardSettings(), registry=_registry(), models_dir=tmp_path, env=ENV)


def test_unsupported_environment_refuses_to_start(tmp_path: Path) -> None:
    registry = _registry()
    _install(tmp_path, registry)
    env = Environment(platform="linux", machine="x86_64", python="3.12.6", packages={})
    with pytest.raises(UnsupportedEnvironmentError, match="not installed"):
        open_guard(GuardSettings(), registry=registry, models_dir=tmp_path, env=env)


def test_tampered_file_fails_the_warm_up_before_loading(tmp_path: Path) -> None:
    registry = _registry()
    _install(tmp_path, registry, **{"model.safetensors": b"WEIGHTS"})  # same size
    loaded: list[Profile] = []

    def factory(profile: Profile, directory: Path) -> ModelBackend:
        loaded.append(profile)
        return Backend()

    guard = open_guard(
        GuardSettings(), registry=registry, models_dir=tmp_path, env=ENV, backend_factory=factory
    )
    guard.start()
    try:
        with pytest.raises(GuardUnavailableError, match="failed to load"):
            asyncio.run(guard.wait_ready())
    finally:
        guard.close(5)
    assert loaded == []


class FakeTokenizer:
    cls_token_id = 101
    sep_token_id = 102

    def __init__(self, prefix: list[int], suffix: list[int]) -> None:
        self.prefix, self.suffix = prefix, suffix

    def __call__(self, text: str, *, add_special_tokens: bool) -> dict[str, list[int]]:
        ids = [ord(c) for c in text]
        return {"input_ids": [*self.prefix, *ids, *self.suffix] if add_special_tokens else ids}


def test_special_tokens_must_be_exactly_cls_and_sep() -> None:
    assert derive_special_tokens(FakeTokenizer([101], [102])) == ([101], [102])
    for prefix, suffix in (([], []), ([2], [102]), ([101], [102, 0]), ([101, 101], [102])):
        with pytest.raises(GuardUnavailableError, match="special tokens"):
            derive_special_tokens(FakeTokenizer(prefix, suffix))


def _config(**changes: Any) -> SimpleNamespace:
    values: dict[str, Any] = {
        "architectures": ["ModernBertForSequenceClassification"],
        "num_labels": 2,
        "id2label": {"0": "SAFE", "1": "INJECTION"},
    }
    values.update(changes)
    return SimpleNamespace(**values)


def test_config_checks_architecture_and_labels() -> None:
    profile = REGISTRY.get("horizon-small").profile
    _check_config(_config(), profile)
    with pytest.raises(GuardUnavailableError, match="architecture"):
        _check_config(_config(architectures=["BertForSequenceClassification"]), profile)
    with pytest.raises(GuardUnavailableError, match="labels"):  # a reversed mapping is refused
        _check_config(_config(id2label={"0": "INJECTION", "1": "SAFE"}), profile)
    with pytest.raises(GuardUnavailableError, match="labels"):
        _check_config(_config(num_labels=3), profile)
    pg2 = REGISTRY.get("pg2-22m").profile  # literal pinned config names, not semantic approval
    _check_config(
        _config(
            architectures=["DebertaV2ForSequenceClassification"],
            id2label={"0": "LABEL_0", "1": "LABEL_1"},
        ),
        pg2,
    )


def test_missing_runtime_is_a_fixed_error(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setitem(sys.modules, "torch", None)  # import torch now raises ImportError
    with pytest.raises(GuardUnavailableError) as info:
        load_transformers_backend(REGISTRY.get("horizon-small").profile, tmp_path)
    assert str(info.value) == MSG_NO_RUNTIME
