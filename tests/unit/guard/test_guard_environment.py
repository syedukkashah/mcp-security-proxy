"""Environment detection and version ranges, read without importing any model runtime."""

from __future__ import annotations

from pathlib import Path

import pytest

from mcp_security_proxy.guard import environment
from mcp_security_proxy.guard.environment import (
    detect_environment,
    normalize_machine,
    parse_specifier,
    read_cpu_flags,
    version_in_range,
)


@pytest.mark.parametrize(
    ("version", "specifier", "expected"),
    [
        ("5.23.0", ">=5.10,<6", True),
        ("5.10", ">=5.10,<6", True),
        ("5.9.9", ">=5.10,<6", False),
        ("6.0.0", ">=5.10,<6", False),
        ("2.15.0+cpu", ">=2.10,<3", True),
        ("5.24.0rc1", ">=5.10,<6", False),
        ("5.20.0.post1", ">=5.10,<6", False),
        ("1.0", "==1", True),
        ("1.0.1", "!=1.0.1", False),
        ("1.2", ">1.1", True),
        ("1.1", "<=1.1", True),
        (None, ">=0", False),
    ],
)
def test_version_in_range(version: str | None, specifier: str, expected: bool) -> None:
    assert version_in_range(version, specifier) is expected


@pytest.mark.parametrize("specifier", ["~=5.1", ">=5.*", "5.1", "", ">=a"])
def test_unsupported_specifiers_raise(specifier: str) -> None:
    with pytest.raises(ValueError, match="unsupported"):
        parse_specifier(specifier)


@pytest.mark.parametrize(
    ("raw", "expected"), [("AMD64", "x86_64"), ("x86_64", "x86_64"), ("aarch64", "arm64")]
)
def test_normalize_machine(raw: str, expected: str) -> None:
    assert normalize_machine(raw) == expected


def test_cpu_flags_read_from_cpuinfo_on_linux(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cpuinfo = tmp_path / "cpuinfo"
    cpuinfo.write_text("processor\t: 0\nflags\t\t: fpu avx2 avx512_vnni\n", encoding="ascii")
    monkeypatch.setattr(environment.sys, "platform", "linux")
    assert read_cpu_flags(cpuinfo) == frozenset({"fpu", "avx2", "avx512_vnni"})
    assert read_cpu_flags(tmp_path / "missing") is None
    monkeypatch.setattr(environment.sys, "platform", "win32")
    assert read_cpu_flags(cpuinfo) is None


def test_detect_environment_reads_metadata_only() -> None:
    env = detect_environment(["pydantic", "surely-not-installed-distribution"])
    assert env.packages["pydantic"]
    assert env.packages["surely-not-installed-distribution"] is None
    assert env.python.count(".") == 2
