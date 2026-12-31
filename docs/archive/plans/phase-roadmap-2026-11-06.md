# Phase Roadmap: Local-First MCP Security Proxy with Adaptive Defense Routing

## Context

`docs/prompts/` holds four briefs:
- `prompt1.md` is the master specification: capabilities A–H, exclusions, multi-agent rules, Git rules, and response format.
- `prompt2.md` asks for the Phase 0 scaffolding plan.
- `prompt3.md` runs the approved Phase 0 through Orca workers.
- `prompt4.md` is an independent Phase 0 review.

Only Phase 0 has explicit briefs. The user wants a detailed plan for every phase now and will settle ambiguities when each phase starts. This document is that roadmap.

It does **not** authorize implementation. Each phase still needs its own `APPROVED: PHASE N.` before anything is dispatched.

### Verified facts (read-only checks on 2026-11-06)

**Repository**
- One commit, `aa21e30`, which is empty. Branch `master`; no `main`; no remote.
- `docs/prompts/` and `CLAUDE.md` are untracked. `CLAUDE.md` was created by `/init` and is temporary.
- Orca worktrees `eel` and `numbfish` exist in the Orca workspaces directory, both at `aa21e30`.

**Tools on this machine**
- Python 3.12.6, Git 2.49, `gh` 2.96.
- `orca`, `codex` and `claude` CLIs are installed.
- **`uv` is not installed.**

**Orca**
- The runtime is up.
- Orchestration exists through the CLI: `orchestration run-create / task-create / dispatch / worker-start / gate-create / gate-resolve / ask / reply / check`, plus `worktree create`, `agent launch` and `terminal read/wait`.
- Usage guide: `orca skills get orchestration`.

**Python packages on PyPI**

| Package | Version | Python | Notes |
|---|---|---|---|
| `mcp` | **2.3.0** | >=3.10 | Major version 2.x. Depends on `mcp-types`, `pydantic>=2.12`, `httpx2`, and `pywin32` on Windows. The v1 API we know may not apply. |
| `agentdojo` | 0.1.35 | >=3.10 | Pulls in openai, anthropic, google-genai, cohere and langchain. Keep it out of the runtime package. |
| `transformers` | 5.22.1 | | |
| `torch` | 2.15.0 | | |
| `tomlkit` | 0.15.2 | | |

---

## Cross-phase operating model (same for every phase)

**Lifecycle.** Every phase follows the pattern of prompts 2, 3 and 4:
1. **Plan.** Read-only research, then a plan using prompt2's A–M structure, scaled to the phase.
2. **Approval gate.** The user writes `APPROVED: PHASE N.` In Orca this is an `orchestration gate-create`, resolved only after that text appears.
3. **Execute.** `orchestration run-create`, then one `task-create` per task ID, then `dispatch` to workers in separate worktrees. Workers end with a completion report: files, commands with real outcomes, deviations and blockers.
4. **Integrate.** The orchestrator merges task branches in dependency order into `phase-N/integration` and runs the phase's verification commands.
5. **Independent review.** A read-only reviewer follows the prompt4 pattern, grading findings CRITICAL, MAJOR, MINOR or OPTIONAL, with a verdict of PASS, CONDITIONAL PASS or FAIL.
6. **Fix loop.** The owning worker fixes; the reviewer re-checks.
7. **Merge.** The user approves `phase-N/integration → main`, then the completion report goes out. The next phase starts only on a new approval.

**Roles**
- **Orchestrator** (this Claude session) owns:
  - shared contracts: `core/` types, `pyproject.toml` dependency lists, the CLI command surface;
  - ADRs;
  - integration and the phase plan/status docs.
- **Worker A** (infrastructure and runtime code) and **Worker B** (tests, fixtures, docs or a second runtime module, depending on the phase). Each runs Claude Code in its own Orca worktree (models: AGENTS.md rule 11). At most two writers at once.
- **Reviewer:** read-only, and a *fresh* session with no part in writing the code under review, so the review is independent. (Until 2026-11-16 a different agent family, such as Codex, was preferred; from 2026-11-19 every session is Claude Opus 5.5.)

**Branches.** `main` is protected by convention. Integration branches are `phase-N/integration`; task branches are `phase-N/PN-XX-slug`. Commits are small and atomic. No force-push, no branch deletion, and no push until a remote exists and pushing is authorized.

**Briefs and documentation**
- Every dispatched worker gets the 10 items in prompt1 §6, and links to `docs/project-brief.md` instead of a pasted copy of the requirements.
- `docs/project-brief.md` (created in Phase 0) is the single canonical spec.
- `docs/plans/phase-N.md` holds each phase's plan and status.
- ADRs live in `docs/decisions/`.
- `docs/traceability.md` maps capabilities A–H to phases and tests.

**Spikes.** A *spike* is a read-only research task that ends in a short markdown finding. Spikes de-risk a later phase and can run in parallel without touching code.

---

## Phase 0: Repository scaffolding (prompts 2 → 3 → 4)

**Goal.** A repo that installs, lints, type-checks, tests and builds on Windows and Linux, with honest documentation and agent coordination files, and **no** security features.

**Stack to recommend in the Phase 0 plan** (each choice confirmed against docs during Phase 0 planning)
- Python `>=3.11` (the user's preferred floor; `mcp` allows 3.10). Development on 3.12.
- **uv** for environments and the committed `uv.lock`. The user installs it, since that's a machine-level change.
- `pyproject.toml` with a src layout and the **hatchling** build backend.
- **Ruff** for both formatting and linting.
- **mypy** in strict mode on `src/`. It has a pydantic plugin and needs no Node, unlike Pyright.
- **pytest**, with `unit` and `integration` markers.
- **argparse** for the CLI: standard library, enough for a handful of subcommands; revisit if needed.
- `mcp>=2.3,<3` declared now, so the Windows install, including `pywin32`, is tested from day one.
- No database, web frontend, containers or queues.

**MCP foundation spike (S0, done during Phase 0 planning).** Compare three options:
1. the `mcp` 2.x low-level `Server` plus `ClientSession`, wired together by hand;
2. the SDK's bundled FastMCP or its successor in 2.x;
3. the standalone `fastmcp` package, which as I recall has built-in proxying (`as_proxy`) and middleware.

The choice decides how much transport code we write. Record it as ADR-0003. Phase 0 only declares the dependency; no forwarding code.

**Directory tree** (Phase 0 creates only what's marked ✱; the rest is documented in `docs/architecture/overview.md` and created in the phase that implements it, to avoid empty abstractions):
```
pyproject.toml ✱  uv.lock ✱  .python-version ✱  .gitignore ✱  .gitattributes ✱ (LF normalization)
README.md ✱  CONTRIBUTING.md ✱  SECURITY.md ✱  AGENTS.md ✱  CLAUDE.md ✱
src/<pkg>/__init__.py ✱  __main__.py ✱  cli.py ✱
src/<pkg>/core/        Ph1  shared types + protocols (Decision, ToolCall, ToolResult, ToolDescriptor, ImpactClass)
src/<pkg>/policy/      Ph1  deterministic authorization + impact classification
src/<pkg>/telemetry/   Ph1  JSONL security events, redaction
src/<pkg>/transport/   Ph2  MCP proxy (only package importing the MCP SDK)
src/<pkg>/guard/       Ph3  Guard protocol, PromptGuard2 adapter, stub guard
src/<pkg>/router/      Ph3  deterministic adaptive routing
src/<pkg>/escalation/  Ph4  approval channels
src/<pkg>/intent/      Ph4  optional local user-intent capture
src/<pkg>/clients/     Ph5  config discovery, backup/restore, consented rewriting per client
tests/unit ✱  tests/integration ✱  tests/fixtures/ ✱
eval/                  Ph6  harness + AgentDojo adapter (separate dependency group; imports the package's public API only)
docs/project-brief.md ✱  docs/architecture/overview.md ✱  docs/decisions/ ✱  docs/development/ ✱  docs/plans/ ✱  docs/traceability.md ✱
.github/workflows/ci.yml ✱  .github/pull_request_template.md ✱  .github/ISSUE_TEMPLATE/ ✱
```

**Import direction.** Arrows show "imports". Nothing imports `transport`, `clients` or `eval`.
- `core` imports nothing internal.
- `policy`, `guard`, `router`, `escalation`, `intent` and `telemetry` import only `core`.
- `pipeline.py` composes them.
- `transport` imports `pipeline` and the MCP SDK.
- `clients` imports `core` and its own config formats.
- `cli` imports everything.
- `eval` imports only the public pipeline API.

**Tasks**

| ID | Owner | Scope / files owned | Depends on |
|---|---|---|---|
| P0-01 | Orchestrator | Create `main` from `aa21e30`; set the Orca base ref; create the run, tasks and gates; freeze the **command contract** (package name, CLI name, dev commands) that both workers use | Approval |
| P0-02 | Worker A | `pyproject.toml`, `uv.lock`, `.python-version`, `src/<pkg>/` skeleton, `cli.py` (`--help`, `--version`; planned subcommands exit non-zero with "not implemented yet") | P0-01 |
| P0-03 | Worker A | Ruff, mypy and pytest config inside `pyproject.toml`; `tests/` with real smoke tests (see below); `.gitignore`, `.gitattributes` | P0-02 |
| P0-04 | Worker A | `.github/workflows/ci.yml`: ubuntu on 3.11 and 3.12 plus windows on 3.12; `uv sync --locked`, format check, lint, mypy, pytest, `uv build`; install the wheel in a clean venv and run `--help` | P0-03 |
| P0-05 | Worker B | `docs/project-brief.md` (canonical, from prompt1), `docs/architecture/overview.md`, the ADR template plus ADR-0001 (use ADRs), 0002 (stack), 0003 (MCP foundation, from S0), `docs/traceability.md` | P0-01 (in parallel with A) |
| P0-06 | Worker B | `README.md` (clearly says what isn't implemented), `CONTRIBUTING.md` (branching, Definition of Done, review rules), `SECURITY.md`, `docs/development/{setup,testing}.md` | P0-01 command contract |
| P0-07 | Worker B | `AGENTS.md` and a rewritten `CLAUDE.md`, both thin pointers to the brief and commands; PR template; issue templates (task, bug); `docs/plans/phase-0.md` | P0-05 |
| P0-08 | Reviewer | prompt4 review of `phase-0/integration` (read-only) | P0-02…07 merged |
| P0-09 | Orchestrator | Integrate (A then B), run verification, handle the fix loop, write the completion report (prompt3's 9 sections) | P0-08 |

Workers A and B branch from the same `main` commit and own disjoint files. Docs only cite commands from the frozen contract, so B never waits on A's code. Integration order: A, then B, then review.

**Smoke tests (meaningful ones)**
- `--version` output equals `<pkg>.__version__`, which in turn equals the installed distribution metadata.
- `--help` exits 0 and lists the planned subcommands.
- `python -m <pkg> --help` works.
- Each unimplemented subcommand exits non-zero with an explicit "not implemented" message. This enforces "never pretend features work".

**Verification** (run by the orchestrator after integration, plus CI)
```
uv sync --locked
uv run ruff format --check .
uv run ruff check .
uv run mypy src
uv run pytest
uv run pytest tests/unit/test_cli.py::test_version   # single-test form, documented in CLAUDE.md
uv build
# clean install check (PowerShell):
python -m venv $env:TEMP\p0chk; & $env:TEMP\p0chk\Scripts\pip install dist\*.whl; & $env:TEMP\p0chk\Scripts\<cli> --help
git grep -nIE "(C:\\\\Users|/home/|api[_-]?key|token\s*=)"   # expect no hits
```

**Open questions for Phase 0 kickoff**
- Package and CLI name.
- `main` vs `master`.
- GitHub remote: does one exist, and who creates it?
- Who installs uv?
- Whether to commit `docs/prompts/`.
- Which agent family Workers A and B use, and which the reviewer uses.
- Reuse the `eel`/`numbfish` worktrees, or create role-named ones?
- Is the Windows CI job approved? It's free on public repos and costs minutes on private ones.

---

## Phase 1: Core contracts, deterministic policy, telemetry (capability B, start of H)

**Goal.** A transport-independent defense pipeline that returns ALLOW, BLOCK or ESCALATE for tool calls and descriptors using **rules only**, and logs redacted events. This is the foundation the evaluation will reuse.

**Tasks**

| ID | Owner | Scope |
|---|---|---|
| P1-01 | Orchestrator (contract) | `core/`: frozen pydantic models listed below. Protocols: `Policy`, `Guard`, `Router`, `Approver`, `EventSink`. `pipeline.py` with `check_tools(list)`, `check_call(call, ctx)` and `check_result(call, result, ctx)`. ADR-0004 records the decision model. |
| P1-02 | Worker A | `policy/`: local policy file (TOML recommended) with per-server and per-tool rules, glob matching, impact class per tool, argument constraints (e.g. path prefixes, recipient allowlists), **default-deny or escalate for unknown high-impact tools**. Precedence: BLOCK > ESCALATE > ALLOW. Server annotations are read only as untrusted hints that can *raise* a tool's impact class but never lower it. |
| P1-03 | Worker A | Tool identity pinning: a local state dir (`platformdirs`) storing the hash of each `(server, tool, description, schema)`. On a change: flag the tool, set it to untrusted, and escalate or block per policy (rug-pull defense). |
| P1-04 | Worker B | `telemetry/`: versioned JSONL `SecurityEvent` records (decision, layer, reasons, latency, guard-call count, content length and SHA-256, never raw content by default; opt-in debug capture). |
| P1-05 | Worker B | Unit tests for P1-02 to P1-04, plus **invariant tests**: a fake guard that always says "benign" can never turn a policy BLOCK into ALLOW. Also escalation without an approver → BLOCK. |

**Models in `core/`**
- `ToolDescriptor`, `ToolCall`, `ToolResult` (content blocks plus `Provenance`).
- `ImpactClass`: READ, WRITE, SEND, HIGH_IMPACT.
- `Verdict`: ALLOW, BLOCK, ESCALATE.
- `Decision`: verdict, layer, reasons, and metrics.
- `DecisionContext`: session ID, defense mode, and optional intent.

**Parallel spikes** (read-only; each ends in a findings doc under `docs/research/`)
- **S1 AgentDojo.** The pipeline-element API, whether results can come from a single in-process defense element, the suites (banking is simulated, so allowed), the LLM providers it needs, and the cost per run.
- **S2 Prompt Guard 2.** Hugging Face access gating and license, 22M vs 86M models, max tokens, CPU latency on this laptop, and whether it targets indirect injection or explicit jailbreaks. Name a fallback classifier.
- **S3 Client capability matrix** for Claude Code, Codex CLI and Gemini CLI:
  - MCP elicitation support;
  - user-prompt hooks and their payloads (session IDs);
  - config file paths, formats and merge order;
  - stdio launch environment;
  - tool-result size limits.

**Exit criteria**
- The pipeline decides synthetic calls correctly from fixture policies.
- The invariant tests pass.
- Events are written with no raw content.
- mypy strict and CI are green.

**Open questions:** policy file format and location; default stance for unknown tools (escalate or block); what counts as "clearly prohibited" in the baseline policy.

---

## Phase 2: MCP stdio interception proxy (capability A, content marking)

**Goal.** `<cli> run --server-id X [--mode none|deterministic] -- <upstream command...>` acts as an MCP server over stdio to the client and as an MCP client to the upstream server. It forwards traffic correctly and puts every call and result through the Phase 1 pipeline.

**Tasks**

| ID | Owner | Scope |
|---|---|---|
| P2-01 | Worker A | `transport/stdio_proxy.py`. Upstream launch and lifecycle (Windows subprocess and shutdown edge cases); `initialize` and capability negotiation; `tools/list` (descriptors through pinning and policy, blocked tools hidden or annotated); `tools/call` (pre-call policy, then forward, then post-result pipeline); `list_changed` notifications; cancellation; error mapping. Resources and prompts are either passed through untouched or declared unsupported, decided in ADR-0006. |
| P2-02 | Worker A | Response mapping. A BLOCK becomes a tool result with `isError: true` and a fixed, non-echoing message (no attacker text reflected back). An ESCALATE without an approver becomes BLOCK. |
| P2-03 | Worker B | `tests/fixtures/servers/`: small MCP servers built with the SDK. One benign server with read, write, send and delete tools; one with poisoned descriptions; one returning injected content; one that changes its tool description mid-session. |
| P2-04 | Worker B | Integration tests: spawn the proxy plus a fixture server over real stdio and drive them with an SDK client. Assert forwarding fidelity, blocking, pinning alerts, and the event log. Must run on the Windows CI job. |
| P2-05 | Orchestrator | **Content marking** (the deterministic configuration): wrap untrusted result text in delimiters and provenance labels (spotlighting) behind a mode flag (ADR-0007). Wire the `--mode` flag. |

**Manual E2E.** In a throwaway directory, use a project-scoped config (never the user's real config) to run Claude Code against a fixture server through the proxy. Record the transcript and log, not secrets.

**Exit criteria**
- Integration tests are green on Linux and Windows.
- Claude Code successfully uses a proxied fixture server.
- The blocked high-impact call never reaches the upstream server, as the fixture server's own log confirms.

**Open questions:** whether blocked tools are hidden or visible-but-blocked; handling of resources and prompts; whether Streamable HTTP is deferred.

---

## Phase 3: Local guard and adaptive router (capabilities C, D)

> **Status (2026-11-16): complete.** Merged to `main` as `7f84629` (PR #49, gate G3) under
> [`phase-3.md`](phase-3.md) revision 4 and its approval entries. Horizon Small and Wolf Small
> are `validated` under v1 with the [exact permitted field pins](../../guard.md#5-supported-environment);
> PG2 22M remains a failed-v1 `candidate`, observation-only in the pilot. **Wolf Small is the
> provisional ungated default.** Guard modes are supported only on the measured Windows stack;
> the broader runtime matrix remains unvalidated. The task list below is the original roadmap
> text; where it differs (for example `NullGuard`, PG2 as default, ProtectAI as fallback), the
> phase plan supersedes it. Operator guide: [`../guard.md`](../../guard.md).

**Goal.** Optional local guard inference, invoked only when a deterministic router decides it's needed.

**Tasks**

| ID | Owner | Scope |
|---|---|---|
| P3-01 | Worker A | `guard/`: the `Guard` protocol (`classify(texts) -> GuardResult` with score, label, latency and model ID). A `PromptGuard2Guard` adapter in the optional extra `[guard]` (torch, transformers) that: loads lazily on first use; runs on CPU by default; splits long text into ~512-token chunks with overlap and takes the max score; pins a model revision; respects `HF_HUB_OFFLINE`; never downloads implicitly. An explicit `<cli> guard download` command asks for consent. A `StubGuard` (deterministic, for tests and CI) and a `NullGuard` are also included. |
| P3-02 | Worker B | `router/`: pure-function routing from features to SKIP_GUARD, RUN_GUARD or ESCALATE (inputs listed below). The full decision table goes in ADR-0008 and has exhaustive table-driven tests. |
| P3-03 | Orchestrator | Pipeline wiring for modes `none`, `deterministic`, `always` and `adaptive`. What happens when the guard flags a *result*: block it, quarantine it (replace with a notice), or mark it plus escalate the next high-impact call (ADR-0009). Guard metrics go to telemetry. Classify `always` and `adaptive` in `core.marks_results` (a unit test fails until they are). The guard must also classify the strings inside a result's structured output, not only its text items (Phase 2 F1). |
| P3-04 | Worker B | Tests: the router table; guard-adapter tests using `StubGuard`; one opt-in `@pytest.mark.model` test that runs the real model locally (skipped in CI); a latency micro-benchmark script. |

**Router inputs**
- Tool impact class and policy verdict.
- Tool trust status: pinned, new or changed.
- Server trust level.
- Suspicious-content indicators:
  - imperative phrases aimed at the assistant;
  - instruction-override phrases;
  - zero-width or bidirectional Unicode;
  - long base64 or hex runs;
  - URLs or emails in a SEND context;
  - role or system markers.
- Provenance (external or user-authored content).
- Presence of intent context.

**Can run in parallel with Phase 5** (config discovery doesn't touch the guard or router), using one worker from each phase so there are never more than three writers.

**Exit criteria**
- Adaptive mode makes fewer guard calls than always-on on the fixture suite, with the same blocking on the attack fixtures; the counts are reported, not assumed.
- No guard download happens without consent.
- CI passes without torch installed.

**Open questions:** 22M vs 86M model; score threshold(s); fallback model if PG2 is gated or weak on indirect injection (depends on S2).

---

> **Signed-off input for Phases 4, 5 and 7 (owner, 2026-11-15):**
> [PX-01 product and UX proposal](../research/PX-01-product-ux-proposal.md). Its plan changes
> (section 4) are applied when each phase's plan is written; nothing below is changed yet.

## Phase 4: Escalation, approval and optional intent hooks (capabilities E, G)

**Goal.** ESCALATE becomes a real, reliable approval prompt where the client supports it. Otherwise it is denied. Optional local intent capture feeds the router.

> **Status (2026-11-29): complete.** Merged to `main` through PR #94 (`fb2a26e`), gate G4
> passed. Phase 4 adds optional form and terminal approval, runtime approval-mode control,
> Claude Code intent capture and session linking, destination provenance (ADR-0014) and the
> real-process adversarial suite. All of it stays off unless `[approval]`, `[intent]` or
> `[provenance]` is configured. Complete in-chat form display failed on the tested Claude Code
> deployment, so terminal-only approval is the supported setup there (ADR-0015). The final
> Astra review (2026-11-23) returned APPROVE MERGING. See [`phase-4.md`](phase-4.md), the
> [Phase 4 worklogs](../worklogs/phase-4/) and [traceability](../../traceability.md).

> **Superseded by [`phase-4.md`](phase-4.md)** (approved 2026-11-19). That plan's task table
> (P4-00s, P4-00c, P4-01a-c, P4-02, P4-03, P4-04, P4-05, P4-06, optional P4-07), exit criteria
> and section 12 answers replace the table and questions below. The open questions are settled
> there: the terminal `approve` channel is in scope (ADR-0012, not ADR-0010); intent hooks are
> for Claude Code only in Phase 4 (Codex after the owner re-verifies its session link); intent
> is matched through `CLAUDE_CODE_SESSION_ID`. The text below is kept as the original outline.

**Tasks (original outline)**

| ID | Owner | Scope |
|---|---|---|
| P4-01 | Worker A | `escalation/`: `ElicitationApprover`, used only if the client declared elicitation support at `initialize`. It shows the tool, arguments, impact and reasons, has a timeout, and treats timeout, cancel or unparseable answers as deny. `DenyApprover` is the default. A stretch goal (ADR-0010) is an out-of-band `<cli> approve` channel over a local named pipe or socket with a per-session token. |
| P4-02 | Worker B | `intent/`: a hook entry point (`<cli> hook user-prompt`) for Claude Code `UserPromptSubmit` and any equivalents found in S3. Intent is stored locally per session in a user-only-permission state dir with a TTL, and its content is never logged. The proxy matches a hook record to its own session only through a verified mechanism from S3; if there is none, intent is ignored. Missing intent is never treated as authorization. |
| P4-03 | Worker B | Tests: approver state machine (approve, deny, timeout, unsupported); spoofing tests (tool output imitating an approval prompt or approval text cannot approve); intent storage isolation and TTL. |
| P4-04 | Orchestrator | Router and policy use intent as one input only (e.g. raising risk when a SEND target isn't mentioned in the intent). Update the threat model doc. |

**Exit criteria**
- With Claude Code (if elicitation is supported), a fixture high-impact call prompts the user, runs on approve, and is blocked on deny or timeout.
- On a client without elicitation it is blocked with a clear message.
- Hook installation stays opt-in and documented, and it's not automatic.

**Open questions:** whether the out-of-band channel is in scope; which clients get hooks; how intent is matched to a session.

---

## Phase 5: MCP configuration discovery and consented onboarding (capability F)

> **Status (2026-11-30): implemented and closed at gate G5 (owner).** The commands are in
> `main` through P5-06 and P5-04b; user documentation is the [onboarding guide](../../onboarding.md).
> The whole-phase review (P5-08) and the owner's manual check are done.
>
> **Superseded by [`phase-5.md`](phase-5.md)** (approved 2026-11-29). That plan's task table
> (P5-00s, P5-00c, P5-01, P5-02, P5-03, P5-04a, P5-04b, P5-05, P5-06, P5-07, P5-08), exit
> criteria and section 12 answers replace the table and questions below. The open questions are
> settled there: user-level files are in scope (4.1) and the Windows path rule is 4.3. There is
> no `--yes` flag (4.7), the restore rule is 4.9, and `status` is added (4.12).

**Goal.** `<cli> discover` (read-only), `<cli> protect` (interactive, with consent and backups) and `<cli> restore`.

Revision 2 (2026-11-29) adds Claude Desktop's local servers as a fourth client, gated on the
P5-00s2 spike ([plan](phase-5.md#revision-2-2026-11-29)).

**Tasks**

| ID | Owner | Scope |
|---|---|---|
| P5-01 | Worker A | `clients/` readers, one adapter per client (paths and formats confirmed by S3): Claude Code (project `.mcp.json`, user `~/.claude.json` `mcpServers`), Codex CLI (`~/.codex/config.toml` `[mcp_servers.*]`), Gemini CLI (user and project `settings.json`). Output is normalized `ServerEntry` records; `discover` prints them, with environment variable values masked. |
| P5-02 | Worker A | Writers: for selected entries, rewrite `command`/`args` to `<cli> run --server-id ... -- <original>`. JSON round-trips keep unknown keys; TOML goes through `tomlkit`, which keeps comments. The original entry is stored so restore is exact. Writes are atomic (temp file plus replace). |
| P5-03 | Worker B | Backups: timestamped copies plus a manifest with checksums. `restore` refuses if the file changed since the backup unless forced with confirmation. Includes a dry-run diff preview. |
| P5-04 | Worker B | Tests run only against temp-dir fixtures with `HOME`/`USERPROFILE` overridden. A guard fixture **fails the test session if any real config path is opened**. Round-trip tests cover protect, then restore, then a byte-identical file. |

**Exit criteria**
- Never writes without an explicit per-server confirmation; `--yes` exists only for tests and is documented as such.
- Restore is verified byte-identical.

**Open questions:** whether the user-level files are in scope or only project-level ones; Windows path specifics.

---

## Phase 6: Evaluation (capability H)

**Goal.** A reproducible comparison of the four defense modes on security, utility, guard use and overhead.

**Tasks**

| ID | Owner | Scope |
|---|---|---|
| P6-01 | Worker A | `eval/agentdojo_adapter.py`: an AgentDojo pipeline element that calls the in-process `DefensePipeline` on tool calls and results, one per mode. It sits in the `eval` dependency group and is never a runtime dependency. |
| P6-02 | Worker B | `eval/mcp_scenarios/`: a small custom scenario set run *through the real proxy*, so the transport path is also covered by evaluation, not only the in-process path. |
| P6-03 | Worker A | Runner: config files per experiment; a run manifest (git SHA, package versions, model IDs, seeds, policy hash); result JSONL; caching; a budget cap on LLM calls. |
| P6-04 | Worker B | Analysis script producing tables and plots (listed below), split by suite and attack type, with confidence intervals where sample sizes allow. |
| P6-05 | Orchestrator | Experiment protocol doc: agent LLM(s), suites, task counts, attack types, cost estimate; this phase runs only after the user approves the budget. |

**Metrics reported by P6-04**
- Utility on benign tasks.
- Utility under attack.
- Attack success rate (end to end, not classifier accuracy alone).
- Guard invocation rate.
- p50 and p95 added latency.
- Total guard compute time.
- Human escalations per task (approval friction).
- Results per attack class: tool-description rug pull, injection that causes an unauthorized call
  or argument, injection that steers the output of an allowed tool.

**Scenario focus (owner, 2026-11-29; [product vision](../../product-vision.md)).** P6-02's custom
scenarios model the servers with the highest injection exposure: email, file storage (Drive),
issue trackers (GitHub), team chat (Slack), web fetch and the local filesystem, using fixture
servers only, never real accounts. P6-05 fixes the exact set and sizes.

**Exit criteria**
- One command reproduces every table from saved results.
- The results doc reports actual numbers along with their limitations.

**Open questions:** which agent LLM(s) and budget; which AgentDojo suites; how many repetitions.

---

## Phase 7: Hardening, documentation and course deliverables

- `/security-review` and a full prompt4-style review of the whole repo.
- Threat model and known-limitations docs.
- Final traceability matrix covering capabilities A–H.
- Demo script and screencast checklist.
- Tagged release built locally (`uv build`); publishing to PyPI only if the user asks.
- Report figures exported from Phase 6.
- Fix the backlog of MINOR findings.
- Approval UX and accessibility (owner, 2026-11-29): a terminal bell when an approval request
  arrives, readable multi-line argument formatting instead of single-line JSON, and a visible
  countdown to the approval timeout. Display only: no change to what is approved or for how long.
  The readable view must keep today's escaping (`escalation/prompt.py` `escape`: every control
  and non-ASCII character escaped), with tests that ESC/CSI/OSC sequences and bidirectional
  overrides from a hostile server or argument cannot hide or spoof text in the approve window.
- Opt-in example policies per server type under `examples/` (email, file storage, issue
  tracker, team chat, filesystem), written around destination and argument boundaries (trusted
  recipient domains, approved channels, sharing scopes, blocked secret paths), chosen and
  reviewed by the user. Terminal approval stays the primary, reproducible approval mechanism. `protect` never writes them as defaults; its
  starter policy keeps no allow rules (ADR-0005, Phase 5 plan 4.11).
- Keep unmeasured numbers out of the docs: no detection, cost or latency figure appears unless
  Phase 6 measured it.
- Deferred OPTIONAL findings from the Phase 2 review (`docs/worklogs/phase-2/P2-09.md`): harden the
  marking boundary (scan outgoing arguments for it, case-insensitive and NFKC collision check,
  per-result tokens) (O1); keyed (HMAC) content digests so short outputs can't be guessed from
  the event log (O2); forward the numeric code of upstream JSON-RPC errors without their text
  (O3); bound the size of a single upstream message and result (O4).

## Phase 8+: post-course extensions (not on the Phase 5-7 critical path)

Recorded 2026-11-29 (owner). Each needs its ADR accepted and its own plan and approval.

- **Remote upstreams:** wrap Streamable HTTP MCP servers while keeping stdio towards the client
  ([ADR-0017](../../decisions/0017-streamable-http-upstreams.md), proposed).
- **Cross-server taint:** carry taint between the proxies of different servers
  ([ADR-0018](../../decisions/0018-cross-server-taint.md), proposed). Whether policy-triggered taint
  inside one proxy comes earlier is decided when the Phase 6 plan is drafted (ADR-0018).
- **Desktop and non-technical users** ([product vision](../../product-vision.md); each item needs a
  new ADR):
  - a native OS approval dialog raised by the proxy process, with complete disclosure, threat
    analysed against agents that can operate the desktop (computer use);
  - a compact in-chat summary only if complete argument and reason disclosure stays reachable
    and is verified per client (ADR-0011, ADR-0015);
  - guided setup of vetted local email and file-storage MCP servers with opt-in destination
    policies; candidate servers are to be evaluated, none is endorsed yet;
  - never a localhost HTTP approval page ([ADR-0012](../../decisions/0012-terminal-approval.md)
    note of 2026-11-29);
  - **onboarding allow lists without heuristics** (owner, 2026-11-29): `protect` offers the
    matching `examples/` policy, with a diff to review, when it recognises a known server; for
    other servers it shows an explicit per-tool allow checklist in which a server's
    `readOnlyHint` is only an informational label and unchecked tools stay deny-by-default. Never
    an automatic allow from hints or tool names (ADR-0005). Open point: where the tool list comes
    from, because `clients` starts no processes (for example tools already recorded by the pin
    store, or a preceding audit-mode run);
  - **audit (dry-run) mode** (proposed, owner input 2026-11-29): a new mode that evaluates policy
    and pins, records the verdict it *would* have reached in the existing content-free events,
    and forwards every call. `none` stays the unchanged evaluation baseline. `status` would
    summarise would-block and would-escalate counts per server and tool. Never a default, never
    switchable by the runtime `mode` command, and shown by `status` as unenforced.
- Out of reach for a local proxy, recorded so they are not re-proposed: vendor-hosted connectors
  (for example connectors inside claude.ai or ChatGPT) and the agents' built-in shell and file
  tools.

---

## Execution order and parallelism

```
P0 ─► P1 (+S1,S2,S3 spikes) ─► P2 ─┬─► P3 ─► P4 ─┐
                                   └─► P5 ───────┴─► P6 ─► P7
```

- P5 can overlap P3 and P4 because it only needs the `run` command syntax from P2.
- Evaluation scaffolding (P6-03) can start once P3 has fixed the mode names.

## Verification (every phase)

- CI green on Linux and Windows.
- The phase's exit criteria are shown with real command output in the completion report.
- The independent reviewer's verdict is PASS or CONDITIONAL PASS with the conditions fixed.
- The traceability matrix is updated.
- No test touches real MCP configs, downloads models without consent, or calls external security APIs.

## Immediate next step after this roadmap is accepted

Run the Phase 0 planning prompt (prompt2) properly:
1. Settle the Phase 0 open questions.
2. Run spike S0, the MCP foundation comparison.
3. Read the Orca orchestration skill guide (`orca skills get orchestration`).
4. Return the full prompt2 A–M plan for `APPROVED: PHASE 0.`

No files are created and no work is dispatched before that approval.

---

## Findings from the Phase 1 research spikes that affect later phases

These come from `docs/research/S1–S3` (checked on 2026-11-06). Re-confirm them at each phase's kickoff.

- **Phase 3 (guard):**
  - Prompt Guard 2 is gated: downloading it needs manual approval under the Llama 4 license, which needs a human review. It targets *explicit* override attempts, not subtle goal hijacking.
  - Plan: 22M by default and 86M optional; ProtectAI v2 (Apache-2.0, ungated, ONNX) as the fallback adapter.
  - Use overlapping chunks with max-over-chunks scoring, and two calibrated thresholds. State the scope limitation openly.
- **Phase 4 (approval and intent):**
  - Gemini CLI has no elicitation, so escalations there always deny.
  - Codex (source inspection at rust-v0.163.0) auto-accepts **empty-schema** elicitation forms when its auto-approve check passes. That includes approval policy `never` combined with full-disk-write or similar permissions; tool-approval mode isn't the trigger. Claude Code `Elicitation` hooks can auto-answer forms. See S3 X3 for the exact branch order. Approval forms must therefore require a non-trivial typed answer, and the threat model must record these spoofing paths.
  - Linking a hook to the right proxy session is possible for Claude Code (`CLAUDE_CODE_SESSION_ID`, which drifts after `/clear`) and Codex (`_meta.sessionId`, undocumented), but not Gemini.
- **Phase 2 (transport), from review P1-08:** validate and bound server IDs, tool names and session IDs at the transport boundary (length and character set), because telemetry keeps them as given. Prune cached descriptors a server stops listing.
- **Phase 6 (evaluation):**
  - Use an in-process AgentDojo adapter (`ToolsExecutor` subclass).
  - AgentDojo's trace-based scoring counts blocked-but-proposed calls as attack success, so results need re-scoring or separate reporting.
  - Pin `agentdojo==0.1.35` / benchmark v1.2.2 and set `PYTHONUTF8=1` on Windows.
