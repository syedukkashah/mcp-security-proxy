# ADR-0002: Python tooling stack

- **Status:** Accepted (2026-11-06)
- **Related:** [`../project-brief.md`](../project-brief.md) section 4; [`../plans/phase-0.md`](../archive/plans/phase-0.md) section B

## Context

The brief asks for an installable Python package with a minimal CLI, automated tests,
reproducible dependencies, Windows development compatibility and simple, established
tooling. Versions were checked on PyPI on 2026-11-06: `mcp` 2.3.0, hatchling 1.33.0,
ruff 0.17.4, mypy 2.4.1, pytest 9.2.0, uv 0.13.7. Development happens on Windows with
Python 3.12; the owner's preferred floor is Python 3.11, and `mcp` requires 3.10 or newer.

## Decision

| Concern | Choice | Alternatives considered |
|---|---|---|
| Python | `requires-python = ">=3.11"`; development on 3.12 (`.python-version`). 3.11 gives `tomllib`, `ExceptionGroup` and `TaskGroup` | 3.10 (below the owner's floor); 3.12 only (narrows CI coverage) |
| Environments and dependencies | **uv** with a committed `uv.lock`; `uv sync --locked` everywhere. One tool for venvs, locking, building and fetching Python versions | pip + venv + pip-tools (more moving parts); Poetry (heavier, nonstandard dependency groups) |
| Packaging | `pyproject.toml`, src layout, **hatchling** backend | uv_build (newer); setuptools (more configuration) |
| Development dependencies | PEP 735 `[dependency-groups] dev` (pytest, ruff, mypy); kept out of the wheel, installed by uv by default | `optional-dependencies` (would expose dev tools to users) |
| Lint and format | **Ruff** for both; rule sets `E,F,W,I,B,UP,SIM,S,PT,RUF`, with `S101` (assert) allowed in tests. The `S` (bandit) rules suit a security project | black + flake8 + isort |
| Type checking | **mypy**, `strict = true`, on `src/`; pydantic plugin added when pydantic models arrive. Pure Python, no Node, CI-friendly | Pyright (faster, but needs Node or a wrapper) |
| Tests | **pytest** with `--strict-markers`; marker `integration`, plus `model` reserved for opt-in real-model tests from Phase 3 | unittest |
| CLI | **argparse** (standard library) | Typer or click |
| MCP SDK | `mcp>=2.3,<3` declared as a runtime dependency in Phase 0 but unused (see below) | Declare it in Phase 2 |
| CI | GitHub Actions with `astral-sh/setup-uv`; actions pinned to commit SHAs; `permissions: contents: read`; ubuntu on 3.11, 3.12, 3.13 plus windows on 3.12 | none |
| License | MIT | Apache-2.0 |

Explicitly not adopted until a phase needs them: databases, web UIs, containers, queues,
torch/transformers (Phase 3, optional extra) and AgentDojo (Phase 6, separate `eval` group).

**Why argparse.** The CLI has only a few subcommands (`run`, `discover`, `protect`,
`restore`). argparse handles that with no extra dependency. The interactive prompts needed
later by onboarding will use `input()` and `getpass` in the onboarding commands, never in the
stdio proxy, whose standard input and output carry the MCP protocol. If the CLI grows
enough that help formatting or completion matters, Typer or click can be reconsidered in a
new ADR.

**Why `mcp` is declared in Phase 0 but unused.** Declaring it now exercises the full install,
including the Windows-only `pywin32` dependency, in local setup and on the Windows CI job from
day one, and it pins the SDK's major version in `uv.lock` before any code depends on it.
Deferring it to Phase 2 would hide install problems until the phase that most depends on the
SDK. A reviewer who sees an unused dependency should refer to this ADR.

## Consequences

- One command set works the same on Windows and Linux; the commands are listed in
  [`../development/setup.md`](../development/setup.md).
- Contributors must install uv first. If uv's Scripts folder is not on `PATH`,
  `python -m uv <cmd>` works.
- Strict mypy and the bandit rules make early code a little slower to write and catch
  problems earlier.
- The `mcp` dependency adds install weight (starlette, uvicorn, httpx2, pydantic and others)
  before any feature uses it.
- Stub subcommands exit with code 3, which is distinct from the code 2 that argparse uses for
  usage errors, so tests can tell "not implemented yet" apart from a bad invocation.

## Note 2026-11-29 (Phase 5, `tomlkit`)

`tomlkit` becomes a runtime dependency (pure Python, MIT) so that onboarding can edit Codex's
TOML configuration while keeping its comments and layout; the standard `tomllib` still reads
policies. Recorded in [ADR-0016](0016-onboarding.md). The runtime dependencies are now `mcp`,
`platformdirs`, `pydantic` and `tomlkit`.

## Note 2026-11-30 (Phase 6, `eval` group)

The separate `eval` dependency group holds `agentdojo==0.1.35` and `matplotlib`, pinned by
`uv.lock`. It is not in `default-groups`, never a runtime dependency and never in the wheel;
CI runs without it. The P6-00s spike locked it with the runtime dependencies on Python 3.11,
3.12 and 3.13 without changing an existing pin. Recorded in
[ADR-0019](0019-evaluation-harness.md); owner decision Q18 of the Phase 6 plan.
