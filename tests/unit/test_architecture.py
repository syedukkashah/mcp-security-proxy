"""Enforce the package dependency rules from docs/architecture/overview.md section 5.

Every module under ``src/mcp_security_proxy`` is parsed (not imported) and its imports are
checked against an allowlist per top-level component. This keeps the decision core free of
transport code, so the evaluation harness can reuse it, and confines the MCP SDK to
``transport``.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

PACKAGE = "mcp_security_proxy"
SRC = Path(__file__).resolve().parents[2] / "src" / PACKAGE

# Internal components each component may import (itself is always allowed).
ALLOWED_INTERNAL: dict[str, set[str]] = {
    "core": set(),
    "policy": {"core"},
    "telemetry": {"core"},
    "guard": {"core"},
    "router": {"core"},
    "escalation": {"core"},
    "intent": {"core"},
    "pipeline": {"core"},
    "marking": {"core"},
    "transport": {"core", "marking", "pipeline"},
    "clients": {"core"},
}
# Entry points wire everything together and are unrestricted.
UNRESTRICTED = {"cli", "__init__", "__main__"}
# Only the transport may talk to the MCP SDK.
SDK_MODULES = {"mcp", "mcp_types"}
SDK_ALLOWED = {"transport"}


def _component(path: Path) -> str:
    relative = path.relative_to(SRC)
    return relative.parts[0].removesuffix(".py")


def _module_name(path: Path) -> list[str]:
    relative = path.relative_to(SRC).with_suffix("")
    parts = [PACKAGE, *relative.parts]
    if parts[-1] == "__init__":
        parts.pop()
    return parts


def _imports(path: Path) -> list[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    module = _module_name(path)
    is_package = path.name == "__init__.py"
    names: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                base = module if is_package else module[:-1]
                base = base[: len(base) - (node.level - 1)]
                prefix = ".".join(base)
                names.append(f"{prefix}.{node.module}" if node.module else prefix)
            elif node.module:
                names.append(node.module)
    return names


def _dynamic_imports(path: Path) -> list[str]:
    """Return a description of every dynamic import call in a module.

    ``__import__(...)`` and ``importlib.import_module(...)`` (also called as ``import_module``)
    would bypass the static rules above, so governed components may not use them at all.
    """
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    found: list[str] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if isinstance(func, ast.Name) and func.id in {"__import__", "import_module"}:
            found.append(f"{func.id}() at line {node.lineno}")
        elif isinstance(func, ast.Attribute) and func.attr in {"__import__", "import_module"}:
            found.append(f"{func.attr}() at line {node.lineno}")
    return found


MODULES = sorted(SRC.rglob("*.py"))


@pytest.mark.parametrize("path", MODULES, ids=lambda p: p.relative_to(SRC).as_posix())
def test_governed_modules_do_not_import_dynamically(path: Path) -> None:
    if _component(path) in UNRESTRICTED:
        return
    assert _dynamic_imports(path) == [], (
        f"{_component(path)} uses a dynamic import, which bypasses the dependency rules"
    )


@pytest.mark.parametrize(
    "source",
    [
        '__import__("mcp")',
        'import importlib\nimportlib.import_module("mcp_security_proxy.policy")',
        'from importlib import import_module\nimport_module("mcp")',
        'import builtins\nbuiltins.__import__("mcp")',
    ],
)
def test_dynamic_import_detector_catches_known_forms(tmp_path: Path, source: str) -> None:
    probe = tmp_path / "probe.py"
    probe.write_text(source, encoding="utf-8")
    assert _dynamic_imports(probe), f"not detected: {source!r}"


def test_source_tree_is_found() -> None:
    assert (SRC / "core" / "models.py") in MODULES


@pytest.mark.parametrize("path", MODULES, ids=lambda p: p.relative_to(SRC).as_posix())
def test_module_respects_dependency_rules(path: Path) -> None:
    component = _component(path)
    for name in _imports(path):
        top = name.split(".")[0]
        if top in SDK_MODULES:
            assert component in SDK_ALLOWED, f"{component} must not import the MCP SDK ({name})"
        if top != PACKAGE or component in UNRESTRICTED:
            continue
        parts = name.split(".")
        if len(parts) == 1:
            # ``import mcp_security_proxy`` or ``from mcp_security_proxy import x``: only the
            # unrestricted entry points may reach into the package root.
            pytest.fail(f"{component} must import a specific component, not the root ({name})")
        target = parts[1]
        if target == component:
            continue
        assert component in ALLOWED_INTERNAL, f"no dependency rule for component {component!r}"
        assert target in ALLOWED_INTERNAL[component], (
            f"{component} must not import {target} ({name})"
        )
