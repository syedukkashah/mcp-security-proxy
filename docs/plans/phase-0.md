# Phase 0 Plan: Repository Scaffolding

Status: **approved 2026-11-06; in progress** (see Status section at end).
Prepared: 2026-11-06. Source briefs: `docs/prompts/prompt1.md`, `prompt2.md`. Roadmap: `docs/plans/phase-roadmap.md` (branch `docs/phase-roadmap`).

---

## A. Current repository and environment findings (verified read-only)

| Item | Finding |
|---|---|
| Git | Repository exists. One empty commit `aa21e30` ("Initial commit"). Branches: `master`, `docs/phase-roadmap` (`177aea0`, roadmap doc, currently checked out), `eel`, `numbfish` |
| `main` branch | **Does not exist** |
| Remote | **None configured**. `gh` 2.96 is logged in as `syedukkashah` (HTTPS) |
| Untracked | `CLAUDE.md` (temporary, from `/init`), `docs/prompts/` (4 briefs) |
| Orca | Runtime ready. Repo registered (id `30a7562a-9ae6-4f1d-9037-d38b45e63f60`). Worktrees `eel`, `numbfish` at `aa21e30`, unused. Orchestration CLI is available: `orchestration run-create/task-create/worker-start/send/gate-create/gate-resolve`, `worktree create`, `repo set-base-ref`. Per the guide, `worker-start --worktree new-top-level --repo id:<id> --name <n> --agent codex|claude` creates the worker's workspace. |
| Agents | `claude`, `codex` CLIs installed |
| OS / shell | Windows 11 Pro; PowerShell 5.1 and Git Bash |
| Python | 3.12.6 only (`py -0` lists only 3.12); no 3.11 interpreter installed locally |
| Git | 2.49.0.windows.1 |
| uv | **Not installed**. Latest on PyPI: 0.13.7 |

**Current PyPI versions:** mcp 2.3.0, mcp-types 2.3.0, fastmcp 4.1.6, hatchling 1.33.0, ruff 0.17.4, mypy 2.4.1, pytest 9.2.0.

### MCP foundation findings (spike S0; wheels inspected in scratch, nothing installed)

**Official `mcp` 2.3.0** (Python >=3.10)
- This is a **breaking major version**.
  - `mcp.server.fastmcp` was removed; `FastMCP` is now `mcp.server.mcpserver.MCPServer`.
  - The low-level `mcp.server.lowlevel.Server` uses handlers passed to the constructor (`on_list_tools`, `on_call_tool`, `on_list_resources`, `on_read_resource`, `on_list_prompts`, `on_get_prompt`, `on_completion`, `on_ping`, ...).
  - Other new pieces: `ServerMiddleware` (`(ctx, call_next)`, wraps every inbound request), `mcp.server.elicitation`, client `ClientSession` / `mcp.client.stdio`, and a "dual-era" protocol runner.
- Any v1-era tutorial or code is unreliable for this project.
- Dependencies include starlette, uvicorn, sse-starlette, pyjwt[crypto], opentelemetry-api, httpx2, and `pywin32` on Windows.

**Standalone `fastmcp` 4.1.6**
- A metapackage over `fastmcp-slim`, built on `mcp>=2.3,<3`.
- Provides `create_proxy(...)`, a `ProxyProvider`, middleware with `on_call_tool` / `on_list_tools` / `on_request` hooks, and it relays elicitation.
- Much less code for us to write, but:
  - it adds a large extra dependency set (rich, pydantic-settings, authlib, py-key-value-aio, ...);
  - it has a fast major-version cadence;
  - by default it forwards every MCP feature, which fails *open* for a security proxy.

**Recommendation (ADR-0003):** use the **official `mcp` 2.x low-level `Server` plus `ClientSession`**. The proxy then forwards only methods we explicitly allow and refuses the rest, keeping fail-closed behavior. It also keeps dependencies down to a single upstream package maintained by the MCP project. `fastmcp` stays a documented fallback, with a time-boxed re-evaluation at the start of Phase 2 if hand-written forwarding becomes too expensive. Phase 0 only declares the dependency and adds no forwarding code.

---

## B. Proposed technology stack

| Concern | Choice | Why | Alternatives considered | Phase 0? |
|---|---|---|---|---|
| Python | `requires-python = ">=3.11"`; dev on 3.12 (`.python-version`) | User floor; `mcp` needs >=3.10; 3.11 gives `tomllib`, `ExceptionGroup`, `TaskGroup` | 3.10 (rejected: user's floor), 3.12-only (narrows CI coverage) | Yes |
| Env / deps | **uv** with committed `uv.lock`; `uv sync --locked` everywhere | Fast; one tool for venv, lock, build and Python installs (can fetch 3.11 for local tests) | pip+venv+pip-tools (more moving parts), Poetry (heavier, nonstandard dependency groups) | Yes; **uv must be installed first** |
| Packaging | `pyproject.toml`, src layout, **hatchling** backend | Standard and stable, small config | uv_build (newer, fine), setuptools (more config) | Yes |
| Dev deps | PEP 735 `[dependency-groups] dev = [pytest, ruff, mypy]` | Kept out of the wheel; uv installs them by default | `optional-dependencies` (would leak dev tools to users) | Yes |
| Lint / format | **Ruff** (format plus lint: `E,F,W,I,B,UP,SIM,S,PT,RUF`; `S101` allowed in tests) | One fast tool; the `S` (bandit) rules suit a security project | black+flake8+isort | Yes |
| Types | **mypy** `strict = true` on `src/`, pydantic plugin later | Pure Python (no Node), mature pydantic support, CI-friendly | Pyright (needs Node or a wrapper; faster but heavier on Windows CI) | Yes |
| Tests | **pytest** with `--strict-markers`; markers `integration` and `model` (opt-in, Phase 3) | Standard | unittest | Yes |
| CLI | **argparse** (stdlib) | No dependency for a few subcommands; interactive prompts later use `input()` / `getpass` in the onboarding CLI, not in the stdio proxy | Typer/click (nicer help, extra dependency; revisit if the CLI grows) | Yes |
| MCP | `mcp>=2.3,<3` declared as a runtime dependency | Exercises the Windows install (`pywin32`) and locks the version from day one | Declare in Phase 2 (hides install issues until later) | Declared only |
| CI | GitHub Actions; `astral-sh/setup-uv`; actions pinned to commit SHAs; `permissions: contents: read` | Free; least-privilege token; supply-chain hygiene | none | Yes (runs once a remote exists) |
| Excluded | DB, web UI, containers, queues, torch/transformers (Phase 3, optional extra), agentdojo (Phase 6, `eval` group) | No requirement yet | n/a | No |

---

## C. Recommended directory tree

Phase 0 creates only the entries marked ✱. Other packages are created by the phase that implements them; they're documented in `docs/architecture/overview.md` so the layout is fixed without empty modules.

```
.
├── pyproject.toml ✱            # metadata, deps, dependency-groups, ruff/mypy/pytest config
├── uv.lock ✱
├── .python-version ✱           # 3.12
├── .gitignore ✱  .gitattributes ✱ (text=auto eol=lf)
├── README.md ✱  CONTRIBUTING.md ✱  SECURITY.md ✱
├── AGENTS.md ✱                 # canonical agent rules + commands (Codex reads this)
├── CLAUDE.md ✱                 # imports @AGENTS.md + Claude-specific notes only
├── src/mcp_security_proxy/
│   ├── __init__.py ✱           # __version__ from importlib.metadata
│   ├── __main__.py ✱           # python -m entry
│   ├── cli.py ✱                # argparse; --version; planned subcommands report "not implemented"
│   ├── py.typed ✱
│   ├── core/        (Ph1)  shared models + protocols
│   ├── pipeline.py  (Ph1)  composes policy → router → guard → escalation → telemetry
│   ├── policy/      (Ph1)  deterministic authorization, impact classes, tool pinning
│   ├── telemetry/   (Ph1)  JSONL events, redaction
│   ├── transport/   (Ph2)  MCP stdio proxy; only package importing `mcp`
│   ├── guard/       (Ph3)  Guard protocol, PromptGuard2 adapter, StubGuard
│   ├── router/      (Ph3)  adaptive routing decision table
│   ├── escalation/  (Ph4)  approvers
│   ├── intent/      (Ph4)  optional local intent capture
│   └── clients/     (Ph5)  config discovery, backup/restore, consented rewrite
├── tests/
│   ├── conftest.py ✱
│   ├── unit/test_cli.py ✱
│   ├── integration/test_installed_cli.py ✱   # subprocess against installed console script
│   └── fixtures/README.md ✱                  # conventions for future MCP fixture servers
├── eval/        (Ph6)  separate dependency group; imports only the public package API
├── docs/
│   ├── project-brief.md ✱      # THE canonical spec (from prompt1)
│   ├── architecture/overview.md ✱
│   ├── decisions/ ✱            # 0000-template, 0001-record-decisions, 0002-stack, 0003-mcp-foundation
│   ├── development/setup.md ✱  testing.md ✱
│   ├── plans/ ✱                # phase-roadmap.md (existing), phase-0.md (this plan + status)
│   ├── traceability.md ✱       # capabilities A–H → phase → tests
│   └── prompts/ (?)            # commit or not, decision M3
└── .github/
    ├── workflows/ci.yml ✱
    ├── pull_request_template.md ✱
    └── ISSUE_TEMPLATE/task.yml ✱ bug.yml ✱ config.yml ✱
```

---

## D. Architecture and component responsibilities

```
 MCP client (Claude Code / Codex / Gemini)
        │ stdio JSON-RPC
 ┌──────▼─────────────────────────── transport/ (MCP server side) ─────────────┐
 │  tools/list ─► (1) pipeline.check_tools  ─ pinning + policy on descriptors   │
 │  tools/call ─► (1) pipeline.check_call   ─ policy: ALLOW / BLOCK / ESCALATE  │
 │                    │ ALLOW                     │ ESCALATE ─► (4) escalation  │
 │                    ▼                           │ BLOCK    ─► isError result  │
 │             upstream ClientSession ── stdio ──► real MCP server              │
 │                    │ result                                                  │
 │                    ▼                                                         │
 │            (2) pipeline.check_result ─► (3) router ─► guard? ─► decision     │
 └────────────────────────────────────────────────┬────────────────────────────┘
                                                  ▼ (5) telemetry.EventSink (JSONL, redacted)
```

**The five interfaces from prompt2 §4.** All are defined in Phase 1 in `core/`, and Phase 0 defines none of them.
1. **Outgoing call → policy:** `Policy.evaluate_call(ToolCall, DecisionContext) -> Decision`.
2. **Returned content → routing:** `Router.route(ToolCall, ToolResult, DecisionContext, policy_decision) -> RouteDecision`.
3. **Routing → guard:** `Guard.classify(Sequence[str]) -> GuardResult` (score, label, latency, model ID). Called only when the route says so.
4. **Decision → response or approval:** `Approver.request(Decision, ToolCall) -> ApprovalOutcome`. The transport maps the final decision to the MCP response.
5. **Events → instrumentation:** `EventSink.emit(SecurityEvent)`. Evaluation reads the same events.

**Dependency rules (enforced in review; later possibly with an import-linter check)**
- `core` imports nothing internal.
- `policy`, `guard`, `router`, `escalation`, `intent` and `telemetry` import only `core`.
- `pipeline` composes them.
- `transport` is the only importer of `mcp`.
- `clients` stands alone and doesn't import `transport`.
- `cli` wires everything together.
- `eval/` lives outside the package and uses only the public pipeline API, so evaluation reuses the production decision logic with no coupling in the other direction.

---

## E. Detailed Phase 0 tasks

**P0-01 Orchestrator: base and contract** (no worker)
1. Create `main` at `aa21e30`, then fast-forward-merge `docs/phase-roadmap` into `main` (approved roadmap).
2. Create `phase-0/integration` from `main`.
3. Point Orca's base ref at `main`.
4. Create the Orca run, the tasks P0-02…P0-09, and gate G0 (final merge approval).
5. Freeze the **command contract** shown below; both workers' briefs include it verbatim.

Command contract:
```
dist name: mcp-security-proxy      import: mcp_security_proxy      console script: mcp-security-proxy
uv sync --locked | uv run ruff format --check . | uv run ruff check . | uv run mypy
uv run pytest | uv run pytest -m "not integration" | uv run pytest tests/unit/test_cli.py::test_version | uv build
planned subcommands (stubs): run, discover, protect, restore
```

**P0-02 Worker A: package skeleton**
- `pyproject.toml`: metadata, Apache-2.0 or MIT license (decision M5), `mcp>=2.3,<3`, `[project.scripts]`, hatchling.
- `src/mcp_security_proxy/{__init__,__main__,cli}.py`, `py.typed`, `.python-version`, `uv.lock`.
- CLI behavior:
  - `--version` prints the package version;
  - `--help` lists the subcommands, each marked "(not implemented yet)";
  - every stub prints that to stderr and exits **2**;
  - no subcommand prints help and exits 0.

**P0-03 Worker A: tooling and tests**
- Ruff, mypy (strict, `files = ["src"]`) and pytest sections in `pyproject.toml`; `.gitignore`; `.gitattributes`.
- Tests:
  - `test_version`: CLI output == `__version__` == `importlib.metadata.version(...)`;
  - `test_help_lists_planned_commands`;
  - `test_stub_commands_fail_honestly`: exit 2 plus a "not implemented" message, parametrized over the stubs;
  - `test_module_entrypoint` (`python -m`);
  - `integration/test_installed_cli.py`: runs the installed console script through `subprocess`.
- Local run must also cover Python 3.11 via `uv run --python 3.11 pytest`.

**P0-04 Worker A: CI** `.github/workflows/ci.yml`
- Triggers: `push` to main, `pull_request`.
- Jobs:
  - **lint**: ubuntu, 3.12; format check, ruff, mypy.
  - **test**: matrix of ubuntu {3.11, 3.12, 3.13} plus windows {3.12}; `uv sync --locked`, `uv run pytest`.
  - **build**: ubuntu; `uv build`; then a fresh venv that installs `dist/*.whl` and runs `mcp-security-proxy --version` and `--help`.
- Actions pinned by SHA, `permissions: contents: read`, concurrency group, no secrets used.

**P0-05 Worker B: canonical spec and architecture**
- `docs/project-brief.md`: a faithful restatement of prompt1 with capabilities A–H, exclusions and the threat model. No brand name.
- `docs/architecture/overview.md`: section D above, the package map with phase markers, and the dependency rules.
- `docs/decisions/0000-template.md`, `0001-record-architecture-decisions.md`, `0002-python-tooling-stack.md`, `0003-mcp-foundation.md`, all from sections A and B above.
- `docs/traceability.md`.

**P0-06 Worker B: human-facing docs**
- `README.md`: purpose, an explicit **status: nothing security-related is implemented yet** table, install and dev quickstart (contract commands only).
- `CONTRIBUTING.md`: branch naming, commit style, PR review requirement, Definition of Done.
- `SECURITY.md`: research-prototype status, how to report problems, no guarantees.
- `docs/development/setup.md`: Windows-first steps including uv install options and `uv python install 3.11`.
- `docs/development/testing.md`: unit vs integration vs model markers, single-test invocation, the rule that tests never touch real MCP configs.

**P0-07 Worker B: agent and collaboration files**
- `AGENTS.md`: the canonical agent rules (scope discipline, escalate on architectural conflict, phase gates, Git limits, untrusted-content rule, contract commands), linking to `docs/project-brief.md`.
- `CLAUDE.md`: replaces the temporary `/init` file with `@AGENTS.md` plus a few Claude-only notes.
- `.github/pull_request_template.md`: task ID, scope, tests run with output, checklist.
- `.github/ISSUE_TEMPLATE/{task,bug,config}.yml`.
- `docs/plans/phase-0.md`: this plan plus a status table.

**P0-08 Reviewer:** the prompt4 review of `phase-0/integration`, read-only, with a severity-graded report and a verdict.

**P0-09 Orchestrator: integration and verification**
- Merge P0-02…04 (A), then P0-05…07 (B), into `phase-0/integration`. Use `--no-ff` so each task stays visible.
- Run every section I check, run the fix loop through the owning workers, then write the completion report (prompt3's 9 sections).
- Gate G0: the user approves merging `phase-0/integration → main`.

---

## F. Agent assignment table

| Task | Agent | Files owned (exclusive) | Prereqs | Complexity | Acceptance criteria |
|---|---|---|---|---|---|
| P0-01 | Orchestrator | branches, Orca run/tasks/gates, command contract | Approval | S | `main`, `phase-0/integration` exist; contract in both briefs |
| P0-02 | Worker A (recommended: Codex) | `pyproject.toml`, `uv.lock`, `.python-version`, `src/**` | P0-01 | M | `uv sync --locked` ok; CLI behaves as specified on Windows |
| P0-03 | Worker A | `tests/**`, `.gitignore`, `.gitattributes`, tool sections in `pyproject.toml` | P0-02 | M | All section I checks green locally on 3.12 and 3.11 |
| P0-04 | Worker A | `.github/workflows/**` | P0-03 | S | YAML valid (`actionlint` if available); jobs mirror local commands; SHA pins; least privilege |
| P0-05 | Worker B (recommended: Claude Code) | `docs/project-brief.md`, `docs/architecture/**`, `docs/decisions/**`, `docs/traceability.md` | P0-01 | M | Brief covers A–H and exclusions with no contradictions; 4 ADRs |
| P0-06 | Worker B | `README.md`, `CONTRIBUTING.md`, `SECURITY.md`, `docs/development/**` | P0-01 | M | Every command matches the contract; status table honest; no absolute paths |
| P0-07 | Worker B | `AGENTS.md`, `CLAUDE.md`, `.github/pull_request_template.md`, `.github/ISSUE_TEMPLATE/**`, `docs/plans/phase-0.md` | P0-05 | S | Single source of truth (no duplicated requirements); templates render |
| P0-08 | Reviewer (recommended: fresh Codex session, read-only) | none (read-only) | P0-02…07 integrated | M | prompt4 report with verdict |
| P0-09 | Orchestrator | merges, `docs/plans/phase-0.md` status section (after B is done) | P0-08 | M | All section I checks run and reported truthfully; G0 resolved |

Each worker's brief contains prompt1 §6's 10 items:
- context and a link to `docs/project-brief.md`;
- objective;
- scope;
- owned files;
- dependencies;
- interfaces (the command contract);
- acceptance criteria;
- required tests;
- prohibited changes, which include: **any file not in its ownership list**, installing global tools, touching MCP client configs, downloading models, network calls beyond `uv` package resolution, and pushing;
- a completion report (files, commands run with real output, deviations, blockers).

---

## G. Dependency graph and execution order

```
P0-01 ─┬─► P0-02 ─► P0-03 ─► P0-04 ──┐
       │                             ├─► integrate A then B ─► P0-08 review ─► fixes ─► P0-09 verify ─► G0 merge
       └─► P0-05 ─► P0-07 ──┐        │
           P0-06 ───────────┴────────┘
```
- Two writers run in parallel (A and B) in separate Orca worktrees created by `worker-start --worktree new-top-level --name p0-infra|p0-docs`, both branched from the same `main` commit. File ownership doesn't overlap.
- B never reads A's code; it uses only the frozen contract. If A has to change the contract (e.g. a name collision), A stops and escalates; the orchestrator updates both briefs.
- Integration order: A, then B, so B's docs can be checked against working commands.
- The reviewer starts only after integration and works on the combined state, not on individual branches.
- The `eel` and `numbfish` worktrees stay untouched (see M6).

---

## H. Proposed GitHub issues (created only after approval and only if a remote exists)

| ID | Title | Goal / scope | Files | Deps | Acceptance | Tests | Agent | Evidence |
|---|---|---|---|---|---|---|---|---|
| P0-01 | Establish main branch and Phase 0 contract | Base branch, integration branch, command contract | none (git) | none | Branches exist; contract recorded in phase-0.md | none | Orchestrator | `git branch -a` output |
| P0-02 | Python package skeleton and honest CLI | Installable src-layout package, `--version`, stub subcommands | pyproject, uv.lock, src/** | P0-01 | Section I checks 1–2 pass | test_cli | Worker A | Command output in PR |
| P0-03 | Dev tooling and meaningful smoke tests | Ruff/mypy/pytest config and tests | tests/**, pyproject tool sections, .git* | P0-02 | Checks 3–5 pass on 3.11 and 3.12 | unit + integration | Worker A | pytest output |
| P0-04 | CI workflow (Linux + Windows) | GitHub Actions lint/test/build | .github/workflows/** | P0-03 | Green CI run | CI | Worker A | CI run link |
| P0-05 | Canonical project brief, architecture, ADRs | Single source of truth | docs/project-brief.md, docs/architecture, docs/decisions, docs/traceability.md | P0-01 | Reviewer finds no contradictions with prompt1 | none | Worker B | Review notes |
| P0-06 | README, contributing, security, dev guides | Onboarding docs | README, CONTRIBUTING, SECURITY, docs/development | P0-01 | Fresh-clone setup works by following the docs | manual walkthrough | Worker B | Walkthrough log |
| P0-07 | Agent instructions and GitHub templates | AGENTS/CLAUDE, PR and issue templates | AGENTS.md, CLAUDE.md, .github/* templates, docs/plans/phase-0.md | P0-05 | No duplicated requirements | none | Worker B | Diff |
| P0-08 | Independent Phase 0 review | prompt4 review | none | P0-02…07 | Verdict delivered | read-only checks | Reviewer | Report |
| P0-09 | Integrate, verify, report | Merge and verification | none | P0-08 | All checks pass; G0 approved | full suite | Orchestrator | Completion report |

---

## I. Testing and CI strategy, and Phase 0 verification

Commands, run from a fresh clone on Windows by the orchestrator in P0-09:

| # | Criterion | Command | Expected |
|---|---|---|---|
| 1 | Installs cleanly | `git clone <repo> chk && cd chk && uv sync --locked` | exit 0, no lock changes |
| 2 | CLI help works | `uv run mcp-security-proxy --help`; `uv run python -m mcp_security_proxy --version` | exit 0; version printed |
| 3 | Lint and format | `uv run ruff format --check .`; `uv run ruff check .`; `uv run mypy` | all exit 0 |
| 4 | Smoke tests | `uv run pytest -v`; `uv run --python 3.11 pytest` | all pass; real assertions |
| 5 | Package builds | `uv build`, then `python -m venv $env:TEMP\p0w; & $env:TEMP\p0w\Scripts\pip install (Get-Item dist\*.whl); & $env:TEMP\p0w\Scripts\mcp-security-proxy --version` | wheel and sdist built; clean install works |
| 6 | CI passes | GitHub Actions run on the PR | all jobs green (**needs a remote**; otherwise reported as not run) |
| 7 | Docs sufficient | Follow `docs/development/setup.md` verbatim in a clean clone | works without extra steps |
| 8 | No secrets or absolute paths | `git grep -nIiE "(c:[\\/]users|/home/|d:[\\/]orca|api[_-]?key|secret|token\s*[:=])"` | no hits, apart from documented false positives |
| 9 | No MCP config touched | Code review plus `git grep -nE "\.mcp\.json|\.claude\.json|\.codex|\.gemini"` limited to docs | only documentation mentions |
| 10 | Honest about unimplemented work | README status table; stub commands exit 2 | reviewer confirms |

---

## J. Key risks and architecture decisions

| Risk | Impact | Mitigation |
|---|---|---|
| `mcp` 2.x is new and most examples online are v1 | Wrong API assumptions in Phase 2 | ADR-0003 records the v2 facts above; workers must cite the installed SDK source and docs, not memory |
| uv not installed | Phase 0 blocked | User installs it before dispatch (M2) |
| No remote | CI, PRs and issues can't be verified | Local integration still works; criterion 6 reported as "not run" until a remote exists (M1) |
| Only Python 3.12 locally | 3.11 floor untested | `uv python install 3.11` (local, per user) plus the CI matrix |
| `pywin32` / Windows install quirks | Install failures for teammates | Windows CI job; `mcp` declared in Phase 0 |
| Doc and code drift between parallel workers | Docs cite wrong commands | Frozen command contract; B integrated after A; verification #7 |
| Agents duplicating requirements | Contradictory instructions | `project-brief.md` is canonical; AGENTS.md and CLAUDE.md only link to it |
| Free GitHub plan: branch protection is unavailable on private repos | "Review required" can't be enforced | Enforced by convention plus the orchestrator gate; public repo gets real protection (M1) |
| Unused `mcp` dependency flagged | Reviewer noise | Rationale recorded in ADR-0002 |

**Decisions recorded as ADRs:**
- 0001: use ADRs.
- 0002: tooling stack.
- 0003: official `mcp` 2.x low-level SDK, fail-closed forwarding allowlist, fastmcp as fallback.

---

## K. Explicit exclusions and deferred work

Excluded from Phase 0 (prompt2 §6):
- MCP forwarding;
- guard models or inference;
- classifiers;
- policy evaluation;
- routing;
- intent hooks;
- config rewriting;
- approvals;
- AgentDojo.

Also deferred:
- `core/` types (Phase 1);
- the import-linter rule;
- coverage thresholds;
- release automation and PyPI publishing;
- pre-commit hooks (optional, can be added in Phase 1 if wanted);
- Streamable HTTP.

---

## L. Execution plan after `APPROVED: PHASE 0.`

1. **Preconditions.** Confirm uv is installed (`uv --version`) and that the M1–M7 answers are recorded. Check `git status` and keep untracked files.
2. **P0-01.** Run:
   ```
   git branch main aa21e30
   git switch main
   git merge --ff-only docs/phase-roadmap
   git switch -c phase-0/integration
   orca repo set-base-ref ...  # base: main
   ```
   - If approved, `git add docs/prompts` on `main` (decision M3).
   - Create the Orca run with `orca orchestration run-create`, the tasks with `task-create`, and gate G0 with `gate-create`.
3. **Dispatch** two `orca orchestration worker-start --worktree new-top-level --repo id:30a7562a-… --name p0-infra|p0-docs --agent <A>|<B> --spec "<brief>"` workers, then end the turn; Orca wakes the orchestrator on messages or `worker_done`.
4. **Handle messages.** Answer `ask` questions that the brief settles. Anything architectural goes to the user.
5. **Integrate.**
   ```
   git merge --no-ff p0-infra
   git merge --no-ff p0-docs
   ```
   - Both merge into `phase-0/integration`.
   - Then run the section I checks.
6. **Review.** Start the P0-08 reviewer worker (read-only spec, prompt4 text) on the integration worktree. Send its findings to the owning workers with `send`. Re-verify.
7. **Complete.** Write the completion report. Gate G0: the user approves the merge to `main`. Push only if a remote exists and pushing is authorized.
8. **Stop.** Phase 1 doesn't start without separate approval.

---

## M. Questions that need your input

| # | Question | Recommendation |
|---|---|---|
| M1 | GitHub remote: create a repo now? Public or private? Under `syedukkashah` or an org? Who creates it? | Public repo, created by me with `gh repo create` once you authorize it (enables free branch protection and Actions minutes) |
| M2 | Install uv: who and how? | You run `winget install --id=astral-sh.uv -e` (or `python -m pip install --user uv`) |
| M3 | Commit `docs/prompts/` to the repo? | Yes, as historical inputs; `project-brief.md` is canonical |
| M4 | Names: dist `mcp-security-proxy`, import `mcp_security_proxy`, CLI `mcp-security-proxy`? | Yes (generic, no brand) |
| M5 | License | MIT (or Apache-2.0 for a patent grant) |
| M6 | Worker agents: A=Codex, B=Claude Code, reviewer=fresh Codex? New `p0-*` worktrees and leave `eel`/`numbfish` alone? | Yes / yes |
| M7 | Base branch `main` (rename away from `master`)? | `main` at `aa21e30`; leave `master` in place until you choose to delete it |

---

## Phase 0 approval checklist

- [ ] Stack (section B) and ADR-0003 MCP foundation choice accepted
- [ ] Directory tree (section C) accepted, including "create packages only when implemented"
- [ ] Task split and file ownership (sections E and F) accepted
- [ ] M1–M7 answered
- [ ] uv installed
- [ ] Reply `APPROVED: PHASE 0.` (with any modifications)

---

## Approval record and status

Approved 2026-11-06 with the section M recommendations, except M1:

| # | Decision |
|---|---|
| M1 | **Private** GitHub repo `syedukkashah/mcp-security-proxy`, created by the orchestrator. Branch protection can't be enforced on the free plan, so review is required by convention plus orchestrator gate G0 |
| M2 | uv 0.13.7 installed with `pip install --user`. Its Scripts directory is not on PATH on the dev machine, so call it as `python -m uv` locally; docs and CI use `uv` |
| M3 | `docs/prompts/` committed as historical inputs; `docs/project-brief.md` is canonical |
| M4 | dist and CLI `mcp-security-proxy`, import `mcp_security_proxy` |
| M5 | MIT |
| M6 | Worker A = Codex, Worker B = Claude Code, reviewer = fresh Codex session; new `p0-*` worktrees |
| M7 | `main` created from `aa21e30`; `master` left in place |

Ownership change from section F: the orchestrator, not Worker B, owns `docs/plans/**`.

Deviations recorded during execution:
- Unimplemented subcommands exit with **3** (`EXIT_NOT_IMPLEMENTED`), not 2, because argparse already uses 2 for usage errors.
- Orca named the worker branches `syedukkashah/p0-infra` and `syedukkashah/p0-docs`, not `phase-0/P0-XX-*`. Both were merged with `--no-ff` into `phase-0/integration`.
- Hatchling needs `README.md` (owned by Worker B), so Worker A verified with a temporary uncommitted stub. The integrated branch builds normally.
- The orchestrator removed the temporary `/init`-generated `CLAUDE.md`; Worker B's version replaces it.

| Task | Status |
|---|---|
| P0-01 | done: `main`, `phase-0/integration`, private remote, Orca run `run_0caef5377ae7` |
| P0-02 … P0-04 | done (Worker A, Codex): merged |
| P0-05 … P0-07 | done (Worker B, Claude Code): merged |
| P0-08 | done: Codex reviewer, CONDITIONAL PASS (0 critical, 0 major, 2 minor, 1 optional); all 3 fixed by Worker A and merged |
| P0-09 | done: local verification and CI re-run on PR #1; awaiting G0 (owner approval to merge into `main`) |
