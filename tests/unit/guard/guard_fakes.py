"""Shared fakes for the guard tests: a synthetic registry with tiny files, fake backends, and
guards against network access and model-runtime imports."""

from __future__ import annotations

import hashlib
import importlib.abc
import socket
import sys
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import pytest

from mcp_security_proxy.guard.artifacts import profile_dir
from mcp_security_proxy.guard.environment import Environment
from mcp_security_proxy.guard.probes import MALICIOUS
from mcp_security_proxy.guard.profiles import HashSource, ModelFile
from mcp_security_proxy.guard.registry import (
    GUARD_DEPENDENCIES,
    REGISTRY,
    EntryStatus,
    Registry,
    RegistryEntry,
)
from mcp_security_proxy.guard.runtime import ModelBackend

FILES = {"model.safetensors": b"tiny weights", "config.json": b'{"tiny": true}'}
RUNTIME_MODULES = ("torch", "transformers", "huggingface_hub", "safetensors", "tokenizers")
GOOD_ENV = Environment(
    platform="linux",
    machine="x86_64",
    python="3.12.6",
    packages={
        "torch": "2.15.0",
        "transformers": "5.23.0",
        "tokenizers": "0.23.3",
        "safetensors": "0.8.0",
    },
    cpu_flags=None,
)
_MALICIOUS_TEXTS = {text for _, text in MALICIOUS}


def generic_entry(entry: RegistryEntry, **changes: Any) -> RegistryEntry:
    """``entry`` with the broad candidate constraints (any supported platform, Python 3.11-3.13,
    the [guard] extra ranges), so a test of generic behaviour does not depend on the exact stack
    a real validated entry is pinned to."""
    fields = RegistryEntry.model_fields
    broad = {name: fields[name].default for name in ("python", "platforms", "machines")}
    return entry.model_copy(update={**broad, "dependencies": GUARD_DEPENDENCIES, **changes})


def synthetic_registry(status: EntryStatus = EntryStatus.VALIDATED) -> Registry:
    """The horizon-small entry with two tiny files whose hashes are registered."""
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
    profile = base.profile.model_copy(update={"files": files})
    entry = generic_entry(base, profile=profile, status=status, validation_report="report.json")
    return Registry([entry], default_profile="horizon-small")


def install(root: Path, registry: Registry, **override: bytes) -> Path:
    directory = profile_dir(root, registry.get(None).profile)
    directory.mkdir(parents=True, exist_ok=True)
    for name, data in {**FILES, **override}.items():
        (directory / name).write_bytes(data)
    return directory


class ProbeBackend(ModelBackend):
    """Scores the fixed malicious probes high and everything else low (or reversed)."""

    def __init__(self, *, reversed_labels: bool = False) -> None:
        self.reversed_labels = reversed_labels
        self._texts: dict[int, str] = {}

    def tokenize(self, text: str) -> list[int]:
        key = len(self._texts) + 10
        self._texts[key] = text
        return [key]

    def special_tokens(self) -> tuple[list[int], list[int]]:
        return [1], [2]

    def logits(self, input_ids: Sequence[int]) -> Sequence[float]:
        malicious = self._texts[input_ids[1]] in _MALICIOUS_TEXTS
        if self.reversed_labels:
            malicious = not malicious
        return [-4.0, 4.0] if malicious else [4.0, -4.0]


def snapshot(root: Path) -> dict[str, tuple[int, int, str]]:
    """Every file under ``root`` with size, mtime and content hash (read-only checks)."""
    if not root.exists():
        return {}
    return {
        path.relative_to(root).as_posix(): (
            path.stat().st_size,
            path.stat().st_mtime_ns,
            hashlib.sha256(path.read_bytes()).hexdigest(),
        )
        for path in sorted(root.rglob("*"))
        if path.is_file()
    }


class _ImportBlocker(importlib.abc.MetaPathFinder):
    def __init__(self) -> None:
        self.attempts: list[str] = []

    def find_spec(self, fullname: str, path: Any, target: Any = None) -> None:
        if fullname.split(".")[0] in RUNTIME_MODULES:
            self.attempts.append(fullname)
            raise ImportError(f"blocked in this test: {fullname}")
        return None


@contextmanager
def no_network_no_runtime(monkeypatch: pytest.MonkeyPatch) -> Iterator[_ImportBlocker]:
    """Fail on any socket use or any attempt to import the model runtime."""

    def refuse(*args: object, **kwargs: object) -> None:
        raise AssertionError("network access attempted")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    for name in list(sys.modules):
        if name.split(".")[0] in RUNTIME_MODULES:
            monkeypatch.delitem(sys.modules, name)
    blocker = _ImportBlocker()
    sys.meta_path.insert(0, blocker)
    try:
        yield blocker
    finally:
        sys.meta_path.remove(blocker)
