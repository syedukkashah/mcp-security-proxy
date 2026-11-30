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
    # The session factory wires one session's layers for ``run`` and the evaluation harness
    # (ADR-0019 §2); it never reaches the transport, the onboarding code or the command line.
    "session": {
        "core",
        "escalation",
        "guard",
        "intent",
        "marking",
        "pipeline",
        "policy",
        "router",
        "telemetry",
    },
}
# Entry points wire everything together and are unrestricted.
UNRESTRICTED = {"cli", "__init__", "__main__"}
# Only the transport may talk to the MCP SDK.
SDK_MODULES = {"mcp", "mcp_types"}
SDK_ALLOWED = {"transport"}
# Only the guard may load model libraries (ADR-0009); the approval and intent paths stay light.
GUARD_ONLY_MODULES = {"torch", "transformers", "huggingface_hub", "safetensors", "tokenizers"}
# Per-component bans on standard-library modules (ADR-0011, ADR-0012, ADR-0013):
# the intent hook is synchronous, offline and runs no processes; the approval endpoint speaks
# length-prefixed JSON and never deserializes Python objects.
FORBIDDEN_STDLIB: dict[str, set[str]] = {
    "intent": {"asyncio", "http", "socket", "ssl", "subprocess", "urllib.request"},
    "escalation": {"marshal", "pickle", "shelve"},
    # Onboarding reads and writes files only: it never runs a client or reaches the network
    # (ADR-0016).
    "clients": {"http", "socket", "subprocess", "urllib.request"},
}
# Process-starting ``os`` functions, banned per component alongside FORBIDDEN_STDLIB.
FORBIDDEN_OS_CALLS: dict[str, set[str]] = {
    "clients": {
        "execl",
        "execle",
        "execlp",
        "execlpe",
        "execv",
        "execve",
        "execvp",
        "execvpe",
        "fork",
        "forkpty",
        "popen",
        "posix_spawn",
        "posix_spawnp",
        "spawnl",
        "spawnle",
        "spawnlp",
        "spawnlpe",
        "spawnv",
        "spawnve",
        "spawnvp",
        "spawnvpe",
        "startfile",
        "system",
    },
}


def _matches(name: str, modules: set[str]) -> bool:
    return any(name == module or name.startswith(module + ".") for module in modules)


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


def _os_calls(path: Path, names: set[str]) -> list[str]:
    """Return every use of a banned ``os`` function, as ``os.name`` or imported by name."""
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    found: list[str] = []
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Attribute)
            and node.attr in names
            and isinstance(node.value, ast.Name)
            and node.value.id == "os"
        ):
            found.append(f"os.{node.attr} at line {node.lineno}")
        elif isinstance(node, ast.ImportFrom) and node.module == "os":
            found.extend(
                f"from os import {alias.name} at line {node.lineno}"
                for alias in node.names
                if alias.name in names or alias.name == "*"
            )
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
def test_model_libraries_and_banned_modules_stay_out(path: Path) -> None:
    component = _component(path)
    for name in _imports(path):
        if _matches(name, GUARD_ONLY_MODULES):
            assert component == "guard", f"{component} must not import a model library ({name})"
        banned = FORBIDDEN_STDLIB.get(component, set())
        assert not _matches(name, banned), f"{component} must not import {name}"


@pytest.mark.parametrize("path", MODULES, ids=lambda p: p.relative_to(SRC).as_posix())
def test_banned_os_process_calls_stay_out(path: Path) -> None:
    banned = FORBIDDEN_OS_CALLS.get(_component(path), set())
    assert _os_calls(path, banned) == [], f"{_component(path)} must not start processes"


@pytest.mark.parametrize(
    "source",
    [
        "import os; os.system('x')",
        "from os import popen",
        "from os import *",
        "import os; os.startfile",
    ],
)
def test_os_call_detector_catches_known_forms(tmp_path: Path, source: str) -> None:
    probe = tmp_path / "probe.py"
    probe.write_text(source, encoding="utf-8")
    assert _os_calls(probe, FORBIDDEN_OS_CALLS["clients"]), f"not detected: {source!r}"


@pytest.mark.parametrize(
    ("name", "modules", "expected"),
    [
        ("urllib.request", {"urllib.request"}, True),
        ("urllib.parse", {"urllib.request"}, False),
        ("socketserver", {"socket"}, False),
        ("http.client", {"http"}, True),
        ("transformers.pipelines", {"transformers"}, True),
    ],
)
def test_module_matcher(name: str, modules: set[str], expected: bool) -> None:
    assert _matches(name, modules) is expected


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


# ---------------------------------------------------------------------------- evaluation
# ADR-0019 decision 1 and plan 3.1: the package never imports ``eval``; ``eval`` uses only
# public names of the package; only ``eval/agentdojo`` imports AgentDojo and only ``eval/llm``
# imports a provider SDK, so everything else in ``eval`` runs without the eval group.

EVAL = SRC.parents[1] / "eval"
EVAL_MODULES = sorted(EVAL.rglob("*.py"))
AGENTDOJO_MODULES = {"agentdojo"}
AGENTDOJO_ALLOWED = "agentdojo"
PROVIDER_SDK_MODULES = {
    "anthropic",
    "cohere",
    "google.genai",
    "google.generativeai",
    "mistralai",
    "openai",
}
PROVIDER_SDK_ALLOWED = "llm"


def _eval_imports(path: Path, root: Path) -> list[tuple[str, list[str]]]:
    """Return ``(module, imported names)`` for every import in a module under ``root``."""
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    relative = path.relative_to(root.parent).with_suffix("")
    module = list(relative.parts)
    if module[-1] == "__init__":
        module.pop()
    is_package = path.name == "__init__.py"
    found: list[tuple[str, list[str]]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found.extend((alias.name, []) for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            names = [alias.name for alias in node.names]
            if node.level:
                base = module if is_package else module[:-1]
                base = base[: len(base) - (node.level - 1)]
                prefix = ".".join(base)
                found.append((f"{prefix}.{node.module}" if node.module else prefix, names))
            elif node.module:
                found.append((node.module, names))
    return found


def _eval_violations(path: Path, root: Path) -> list[str]:
    """Every breach of the evaluation import rules in one module of the tree at ``root``."""
    subpackage = path.relative_to(root).parts[0] if len(path.relative_to(root).parts) > 1 else ""
    violations: list[str] = []
    for name, names in _eval_imports(path, root):
        if name.split(".")[0] == PACKAGE:
            private = [part for part in name.split(".") if part.startswith("_")]
            private += [item for item in names if item.startswith("_") or item == "*"]
            if private:
                violations.append(f"non-public package name {private} via {name}")
        if _matches(name, AGENTDOJO_MODULES) and subpackage != AGENTDOJO_ALLOWED:
            violations.append(f"agentdojo outside eval/{AGENTDOJO_ALLOWED}: {name}")
        if _matches(name, PROVIDER_SDK_MODULES) and subpackage != PROVIDER_SDK_ALLOWED:
            violations.append(f"provider SDK outside eval/{PROVIDER_SDK_ALLOWED}: {name}")
    if _dynamic_imports(path):
        violations.append("dynamic import, which bypasses the evaluation import rules")
    return violations


def _eval_imported(path: Path, root: Path) -> list[str]:
    return [name for name, _ in _eval_imports(path, root) if name.split(".")[0] == "eval"]


@pytest.mark.parametrize("path", MODULES, ids=lambda p: p.relative_to(SRC).as_posix())
def test_package_never_imports_eval(path: Path) -> None:
    assert _eval_imported(path, SRC) == [], "the package must not import eval"


def test_eval_tree_is_found() -> None:
    assert (EVAL / "model.py") in EVAL_MODULES


@pytest.mark.parametrize("path", EVAL_MODULES, ids=lambda p: p.relative_to(EVAL).as_posix())
def test_eval_respects_import_rules(path: Path) -> None:
    assert _eval_violations(path, EVAL) == []


@pytest.mark.parametrize(
    ("relative", "source"),
    [
        ("runner/run.py", "from mcp_security_proxy.cli import _run_command"),
        ("runner/run.py", "from mcp_security_proxy.transport import _server"),
        ("runner/run.py", "import mcp_security_proxy.transport._server_side"),
        ("runner/run.py", "from mcp_security_proxy.core import *"),
        ("model.py", "import agentdojo"),
        ("runner/run.py", "from agentdojo.agent_pipeline import AgentPipeline"),
        ("llm/adapter.py", "import agentdojo.task_suite"),
        ("model.py", "import openai"),
        ("agentdojo/executor.py", "from anthropic import Anthropic"),
        ("analysis/report.py", "from google import genai\nimport google.genai.types"),
        ("runner/run.py", 'import importlib\nimportlib.import_module("openai")'),
    ],
)
def test_eval_rule_detector_catches_violations(tmp_path: Path, relative: str, source: str) -> None:
    root = tmp_path / "eval"
    probe = root / relative
    probe.parent.mkdir(parents=True, exist_ok=True)
    probe.write_text(source, encoding="utf-8")
    assert _eval_violations(probe, root), f"not detected: {source!r} in {relative}"


@pytest.mark.parametrize(
    ("relative", "source"),
    [
        ("agentdojo/executor.py", "from agentdojo.functions_runtime import FunctionsRuntime"),
        ("llm/adapter.py", "import openai\nfrom anthropic import Anthropic"),
        ("model.py", "from mcp_security_proxy.core import DefenseMode"),
        ("runner/run.py", "from mcp_security_proxy.session import build_session"),
        ("runner/run.py", "from . import _helpers"),
    ],
)
def test_eval_rule_detector_allows_permitted_imports(
    tmp_path: Path, relative: str, source: str
) -> None:
    root = tmp_path / "eval"
    probe = root / relative
    probe.parent.mkdir(parents=True, exist_ok=True)
    probe.write_text(source, encoding="utf-8")
    assert _eval_violations(probe, root) == []


@pytest.mark.parametrize(
    "source",
    ["import eval", "import eval.model", "from eval import model", "from eval.model import X"],
)
def test_package_eval_detector_catches_imports(tmp_path: Path, source: str) -> None:
    probe = tmp_path / PACKAGE / "component" / "module.py"
    probe.parent.mkdir(parents=True)
    probe.write_text(source, encoding="utf-8")
    assert _eval_imported(probe, tmp_path / PACKAGE), f"not detected: {source!r}"
