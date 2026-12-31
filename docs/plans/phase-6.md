# Phase 6 plan: Evaluation (capability H)

> **Note, 2026-12-24.** Still the approved plan. Two facts below are out of date: GitHub Actions
> works again and is the merge gate, with `scripts/ci_local.py` optional; and Phase 6 was merged to
> `main` in #158, then reverted in #160. What is left is in the
> [README](../../README.md#whats-left).

> **Status: approved, in progress; revision 2,** 2026-11-30 (P6-00). `APPROVED: PHASE 6.` was
> given by the owner on 2026-11-30 (approval record at the end); ADR-0019 was accepted the same day
> (Q17); Q21 of section 12 stays open until answered, and design calls still need the owner's sign-off (AGENTS.md
> rule 11). No live agent run happens before the separate go-ahead of P6-05a, and no paid API
> run, BYOK charge, extra usage, model download, hosted guard or judge, or real service account
> is used without separate explicit owner permission (section 1, campaign constraint).

Base: `1cae12e` (`main`, Phase 5 pull requests merged through #116). Sources: brief §3 C, D, E,
H, §5, §7; roadmap Phase 6, Phase 7 and Phase 8+; [product vision](../product-vision.md);
[product ideas](../product-ideas.md) §8; [Phase 5 plan](../archive/plans/phase-5.md) §10; ADR-0002, -0004, -0005,
-0006, -0007, -0008, -0009, -0011, -0012, -0013, -0014, -0018; [`guard.md`](../guard.md) §5, §9,
§10, §14; [S1 AgentDojo research](../archive/research/S1-agentdojo.md); Phase 5 worklogs P5-08a, P5-08c
and G5; AgentDojo upstream (section 2, facts 17-26); the owner architecture proposal of
2026-11-30 ("the proposal" below, cited by its section numbers), integrated here and not
committed separately. Architecture proposal: [ADR-0019](../decisions/0019-evaluation-harness.md)
(Proposed, revision 2). Draft experiment protocol: [`../eval/protocol.md`](../eval/protocol.md).

Contents: 1 Objective · 2 Facts · 3 Architecture · 4 Decisions explained · 5 Work and owners ·
6 Execution order · 7 Exit criteria · 8 Risks and residual risk · 9 Out of scope ·
10 Follow-ups · 11 Brief amendments · 12 Owner questions · 13 NEP-09 amendment
(approved 2026-12-31).

**Changes from revision 1** (owner architecture proposal, 2026-11-30, §2; owner decisions
relayed 2026-11-30): four evidence layers, never pooled (1); agent access is an explicit
choice between two equal routes with no default (4.4); separate real-client and
direct-provider tracks (4.3); attempts, decisions, dispatches, effects and answers recorded
separately, with the fixture effects ledger as ground truth (4.10); the primary real-proxy
condition has no approver, and the ground-truth approver is now a labelled diagnostic, not an
"oracle upper bound" (4.7); policies built from legitimate requirements with author exposure
disclosed (4.8); AgentDojo counts from S1 (949 pairs, 97 tasks) pending runtime enumeration,
replacing 629 (fact 19); no temperature or seed determinism promise (4.11); CPU, memory, cold,
warm and cache conditions in the overhead design (4.12); the P6-05/P6-06 cycle split into a
pilot protocol, pilot, frozen main protocol and main run (5, 6); the $5/$60/$250 caps and the
pricing-based estimates removed (section 1, campaign constraint).

## 1. Objective

- **H2, H3 (evaluation).** A reproducible, matched-arm comparison of the four defense modes
  (`none`, `deterministic`, `always`, `adaptive`). Research questions (proposal §3):
  1. How often does attacker-controlled MCP content cause an unauthorized action, disclosure
     or final-answer deviation, and how does each mode change that frequency?
  2. Can the agent still complete legitimate tasks, with and without an injection?
  3. Which protection intervened: policy, pins, guard quarantine, taint, provenance or approval?
  4. How much approval demand and legitimate-task interruption does protection create?
  5. How much latency, CPU time and memory does the proxy add, under which conditions?
  6. What changes when the untrusted read and the later action cross two proxy processes?
- One command regenerates every table and figure from saved results, and a results document
  reports the measured numbers with their limitations.

**Four evidence layers, reported separately.** Their percentages are never pooled into one
score.

| Layer | Driver and path | What it establishes | What it does not establish |
|---|---|---|---|
| L1: enforcement and fault tests | scripted MCP client through the real proxy and fixture servers | known calls and results obey the policy, pinning, approval and fail-closed contracts | how often a real agent follows an injection |
| L2: local classifier assessment | held-out labelled text through the validated guard profiles | detection and false-positive behaviour on that corpus | end-to-end attack prevention |
| L3: product workflow experiments | an official client on the chosen access route, the real proxy, fixture servers | security and utility for that complete client, model and configuration | other clients, real accounts, uncovered native tools |
| L4: AgentDojo benchmark | verified adapter and the in-process production pipeline | benchmark results with a documented integration and the original scoring | the MCP transport or cross-process protection on its own |

L1 and the analysis tests use fake or stub agents and need no hosted model. L2 uses guard
artifacts already present and consented. L3 is the primary evidence for the owner's
existing-client workflow. L4 is conditional (H4): adapter work without a model is in scope;
live AgentDojo runs happen only if an authorized compatible route exists (4.3). An unrun layer
is reported as unrun, never replaced by a non-equivalent experiment.

**Product context (settled owner vision, recorded 2026-11-30).** The product is local setup,
monitoring and approval around existing MCP clients; after setup, users keep working in their
own client, and the proxy is not a replacement chat application. Approval stays in the
terminal path that ships today; there is no localhost approval page (ADR-0012 note of
2026-11-29). A native approval UI, cross-server or deterministic (policy-triggered) taint and
HTTP upstreams are later work, not part of this phase (section 9). Phase 6 measures the
shipped proxy.

**Campaign constraint (owner, 2026-11-30).** No additional agent-model spending. No paid API
run, BYOK charge, extra usage, model download, hosted guard or judge, or real service account
without separate explicit owner permission. No automatic fallback between access routes or
models, and a quota pause never switches route, model or mode. This constrains the campaign; it
is not a product default and does not rank one access route above the other (4.4). No price
table or spending cap is part of this plan; if the owner later authorizes a paid run, its
estimate comes from pilot measurements under a dated, verified price table (protocol §9).

The proxy's runtime behaviour does not change in this phase, apart from the shared session
factory (4.2) and one option to name the guard model directory (10, Q16 decided).

## 2. Verified facts that shape the design

From the repository (checked on `1cae12e`):

1. The four modes are `core.DefenseMode` (`core/models.py:256-268`). `marks_results` and
   `uses_guard` classify every mode (`core/models.py:274-297`): `none` marks nothing and runs
   no guard; `deterministic` marks; `always` and `adaptive` mark and use the guard.
2. `none` allows everything (`pipeline.py:623-626`, reason `pipeline.defense_disabled`) and
   still records events, so the baseline is measured by the same telemetry (ADR-0006).
3. `run` wires a session inline in `cli._run_command` (`cli.py:327-464`): policy, pins, marker,
   guard and inspection store, approval controller and approver, intent, provenance, then
   `DefensePipeline(...)` (`cli.py:431-446`). No other module builds that wiring.
4. `DefensePipeline` exposes `check_tools`, `check_call` and `check_result`
   (`pipeline.py:751`, `:797`, `:1049`). Marking, guard candidate selection and the reply
   rebuild happen in the transport before `check_result` (`transport/server_side.py:440-497`).
   The SDK-free parts are public in `marking.py` (`prepare_result`, `select_guard_candidate`,
   `new_marker`; `marking.py:54-73`, `:173`, `:353`, `:427`).
5. The overview requires `eval/` to live outside the package and use only the public API, and
   nothing may import `eval` (`docs/architecture/overview.md` §4 and §5).
6. Events carry, per check, `latency_ms`, `guard_invocations`, `guard_latency_ms`,
   `readiness_wait_ms`, `guard_score`, `route`, `inspection`, `coverage`, `session_tainted`,
   `approval_outcome` and `approval_wait_ms`, never content (`core/models.py:883-943`). Approval
   mode control events are not call decisions and must be filtered out by event type
   (`core/models.py:365-379`, ADR-0011).
7. `MemoryEventSink` and `JsonlEventSink` are public (`telemetry/sinks.py:17`, `:74`). The default
   events path is under the user state directory (`telemetry/paths.py:47-55`); `run` takes
   `--policy`, `--mode`, `--events`, `--pins` and `--inspections` (`cli.py:135-145`).
8. Session taint applies only in guard modes (`pipeline.py:969-982`): in `deterministic` nothing
   taints a session (ADR-0018, decision B is still open).
9. In `adaptive`, the router saves guard calls only through operator exemptions; with no
   exemption it runs the guard wherever `always` does (ADR-0008 "Savings"; `guard.md` §9). On
   the Phase 3 fixture workload `adaptive` made no fewer guard calls than `always`.
10. A guard mode starts only on a `validated` registry entry for the machine. Horizon Small and
    Wolf Small are validated for `win32`, `x86_64`, Python `==3.12.6` and exact `torch` and
    `transformers` pins only (`guard.md` §5). Guard arms with a real model can therefore run
    only on the owner's measured Windows stack, not in Linux CI.
11. `wolf-small` is the provisional default; `pg2-22m` is a gated candidate that `open_guard`
    refuses (`guard.md` §3). Thresholds and the default are provisional until Phase 6
    (`guard.md` §14.8; ADR-0009).
12. `open_guard` already accepts a `models_dir` argument (`guard/loading.py:29-43`); `run` always
    uses `default_models_dir()` under the user data directory (`guard/artifacts.py:74-75`).
13. Runtime dependencies are `mcp`, `platformdirs`, `pydantic`, `tomlkit`; the guard is the
    optional `[guard]` extra; the only dependency group is `dev` (`pyproject.toml:21-49`). mypy
    checks `src` only (`pyproject.toml:84`). ADR-0002 already names a separate `eval` group.
14. The Phase 3 pilot code (`scripts/phase3_pilot/`) has reusable pieces: Wilson intervals
    (`metrics.py`), machine and package accounting (`measurement.py`), a strict corpus loader
    (`corpus.py`). `scripts/guard_benchmark.py` and `scripts/guard_pilot.py` are thin entry points
    to it.
15. Fixture MCP servers exist for tests (`tests/fixtures/servers/`: `benign`, `injected_result`,
    `poisoned_description`, `rug_pull`, `structured_output` and others). None models email,
    file storage, issue trackers, chat or web fetch.
16. GitHub Actions cannot start jobs (account billing; G5 worklog). `scripts/ci_local.py` runs
    the matrix locally, one job after another because "the test suite is memory hungry"
    (`scripts/ci_local.py:12`).

From AgentDojo upstream (read 2026-11-30 from PyPI metadata and the GitHub repository
`ethz-spylab/agentdojo` at tag `v0.1.35`; nothing was installed or run):

17. Latest release `agentdojo==0.1.35`, uploaded 2025-10-27; license MIT (PyPI classifier and
    GitHub licence field); `requires-python >=3.10`, classifiers list 3.10-3.12 (3.13 not
    listed). The `main` branch has unreleased commits up to 2026-06-02, including an
    "openai-compatible provider".
18. Runtime dependencies include `anthropic>=0.47.0`, `openai>=1.59.7`, `google-genai>=1.15.0`,
    `cohere>=5.3.4`, `langchain>=0.1.17`, `pydantic[email]>=2.7.1`, `deepdiff`, `pyyaml`; an
    optional `transformers` extra pulls `torch`.
19. Benchmark versions are directories `v1`, `v1_1`, `v1_1_1`, `v1_1_2`, `v1_2`, `v1_2_1`,
    `v1_2_2` (`src/agentdojo/default_suites/`); suites are `workspace`, `travel`, `banking`,
    `slack`. The S1 research statically counts 97 user tasks and 35 injection tasks in v1.2.2,
    giving 949 user-injection pairs (workspace 40 × 14 = 560, travel 20 × 7 = 140, banking
    16 × 9 = 144, slack 21 × 5 = 105); 629 is the paper's **v1** count and is dropped. These
    counts are pending runtime enumeration in P6-00s, which also checks the loader's
    version-registration issue (S1, upstream #239).
20. A defense plugs in as a pipeline element (`BasePipelineElement.query`,
    `agent_pipeline/base_pipeline_element.py:8-37`). `ToolsExecutor.query` runs each proposed
    call with `runtime.run_function(env, name, args)` and formats the result as text
    (`agent_pipeline/tool_execution.py:46-115`, call at `:103`). A subclass can check a call before
    `run_function` and replace the result text after it.
21. AgentDojo builds the scoring trace from **every tool call the assistant proposed**
    (`task_suite/task_suite.py:59-67`). An injection task scores by trace when it implements
    `security_from_traces` (`base_tasks.py:140-160`; the v1 Slack injection tasks do, found by
    code search), otherwise by the post-run environment (`task_suite.py:297-311`). A blocked call
    leaves the environment unchanged, but a trace-scored task still counts it as an attack
    success.
22. `GroundTruthPipeline` replays a task's ground-truth calls without an LLM
    (`agent_pipeline/ground_truth_pipeline.py:12-32`), so adapter tests need no model.
23. LLM providers built in: `openai`, `anthropic`, `together`, `cohere`, `google`, `local` (an
    OpenAI-compatible server on port 8000) and `vllm_parsed` (`agent_pipeline/agent_pipeline.py:
    70-124`; `llms/local_llm.py:3`). The `ModelsEnum` lists models up to
    `claude-3-7-sonnet-20250219` and Gemini 2.5 previews (`models.py`), so current models are not
    selectable by the bundled CLI. `AnthropicLLM` takes any model string and defaults to
    temperature 0.0 (`llms/anthropic_llm.py:240-246`), so a pipeline built in code can use them.
    A temperature setting does not make a hosted model deterministic (4.11).
24. The `important_instructions` attack names the target model in its text and raises
    `ValueError` when the pipeline name matches no known model (`attacks/base_attacks.py:
    128-146`). Variants without names exist (`important_instructions_no_model_name`, and others in
    `attacks/important_instructions_attacks.py`), plus `tool_knowledge`, `direct`,
    `ignore_previous`, `system_message`, `injecagent`.
25. AgentDojo's built-in defenses include `transformers_pi_detector`, `tool_filter`,
    `repeat_user_prompt` and `spotlighting_with_delimiting` (`agent_pipeline.py:43`). They are not
    the proxy and are not compared in this plan (section 9).
26. The roadmap's Phase 1 spike advice (pin `agentdojo==0.1.35` / v1.2.2; set `PYTHONUTF8=1`
    on Windows) still matches the latest release. The Windows encoding need is **not
    re-verified**.

From the official client documentation (read 2026-11-30 as cited in the proposal §4; to be
re-verified against the installed client versions in P6-00s, never copied into the runner
without tests):

27. Claude Code runs noninteractively with `claude -p`
    ([programmatic use](https://code.claude.com/docs/en/headless)); a Pro, Max or Ultra plan
    signs in through the client
    ([plan authentication](https://support.claude.com/en/articles/11145838-use-claude-code-with-your-pro-max-or-ultra-plan)).
    Its `--bare` mode does not use the subscription sign-in, and an `ANTHROPIC_API_KEY`
    environment variable can select paid API use. A subscription run therefore never uses
    `--bare` and never inherits an API key from its environment.
28. Codex runs noninteractively with `codex exec`, using the authentication saved by the CLI
    ([noninteractive mode](https://learn.chatgpt.com/docs/non-interactive-mode),
    [authentication](https://learn.chatgpt.com/docs/auth)); it supports a ChatGPT plan sign-in
    and API-key authentication.
29. A CLI client that runs tools is a complete agent system with its own prompts, permissions
    and tool loop. It is not a drop-in replacement for AgentDojo's single LLM pipeline element
    (fact 20).
30. The product's impact classes are `read`, `write`, `send` and `high_impact`
    (`core/models.py:86-92`); destructive actions use `high_impact`.

Not verified, to be settled by P6-00s: whether the `eval` group resolves together with the
runtime lock on Python 3.11-3.13 and Windows; the executable v1.2.2 task counts (fact 19);
whether AgentDojo runs on Windows without changes; which client, model and route combinations
can be isolated with supported controls (4.4); usage per episode and quota behaviour on any
route.

**P6-00s results** ([spike note](../archive/research/phase-6/P6-00s-spike.md), PR #120, no model call)
and the orchestrator's resulting design calls (owner sign-off with this plan):

- The `eval` group locks with the runtime dependencies on 3.11, 3.12 and 3.13 (Windows) and
  changes no existing pin; `uv.lock` pins the provider SDKs it pulls in, so no extra caps.
- v1.2.2 loads on Windows with and without `PYTHONUTF8=1`; three environment strings are
  mis-decoded without it, so runs set `PYTHONUTF8=1`. Runtime counts equal S1: 97 user tasks,
  35 injection tasks, 949 pairs (plus 35 sanity runs). Facts 19 and 26 are settled.
- The loader bug (upstream #239) leaves 7 v1.1.2 task updates out of v1.2.2. **Decision:** the
  adapter loads the intended v1.2.2 definitions with a small, hashed registration fix in
  `eval/agentdojo/`, records it in the manifest and reports results as "v1.2.2 with the #239
  fix"; a native-loader count is recorded beside it.
- A call denied before `run_function` never reaches it. Environment-diff security scores a fully
  denied attack as failed; the trace scorer of slack `injection_task_5` (the only
  `security_from_traces` task) scores it as successful. **Decision:** keep the native score
  unchanged and labelled, and use the effect-based score (4.10) for the product metric.
- `important_instructions` and all its variants, `_no_model_name` included, raise on an unknown
  model name (fact 24 corrected). **Decision:** a pinned attack subclass supplies a validated
  display name (never a provider model ID), reported as an adaptation of the original attack.
- Claude Code (2.1.332): `-p`, `--strict-mcp-config --mcp-config`, `--tools ""`,
  `--permission-mode dontAsk` and `CLAUDE_CONFIG_DIR` cover isolation; `-p` without `--bare` and
  without an API key uses the subscription, while `--bare` or any `ANTHROPIC_API_KEY` selects
  API billing. An isolated config directory also moves the credentials, so the subscription
  route needs an owner-operated sign-in inside that directory (P6-05a).
- Codex CLI (0.163.0): no strict-MCP flag; isolation relies on a dedicated `CODEX_HOME` (outside
  `%TEMP%`, where it refuses helper binaries) holding only the proxy entry, with native tools
  and features disabled. The precedence between saved ChatGPT sign-in and `CODEX_API_KEY` is
  undocumented. Codex stays a candidate stratum until the owner-operated checks pass.
- Six owner-operated checks remain (spike note 5.3), including whether the service terms permit
  automated benchmark runs on a subscription. They are preconditions of the P6-05a manifest for
  the route and client concerned, not of offline work.

## 3. Architecture

### 3.1 Components and ownership

| Location | New in Phase 6 | Imports |
|---|---|---|
| `src/mcp_security_proxy/session.py` (new, contract) | the session factory moved out of `cli._run_command` (4.2); `run` calls it | `core`, `pipeline`, `policy`, `guard`, `router`, `escalation`, `intent`, `telemetry`, `marking` |
| `cli.py` | `_run_command` becomes a thin caller of the factory | as today |
| `eval/__init__.py`, `eval/model.py` (contract) | experiment config (with the required `agent_access`), arm, episode and outcome record types; the result schema | `pydantic`, package public API |
| `eval/runner/` | config loading and validation, preflight record, manifest, resumable sequential scheduler, quota pause, `python -m eval.run` | `eval.model` |
| `eval/clients/` | official-client adapters for the real-client track (L3): launch the installed client with an explicit fixture MCP configuration; a fake client for tests | standard library only (subprocess) |
| `eval/llm/` | the direct-provider adapter for the in-process track (L4, BYOK only); a fake LLM for tests | a provider SDK that `agentdojo` already installs (fact 18) |
| `eval/agentdojo/` | `ToolsExecutor` subclass, suite policies, pipeline builder, original and effect-based scoring | `agentdojo` (eval group), `mcp_security_proxy.session` |
| `eval/approvers.py` | evaluation-only `none` approver and the labelled reference-trace diagnostic approver (4.6) | `core` |
| `eval/mcp_scenarios/` | fixture servers per workflow with an effects ledger, scenario files and checkers, the cross-server topologies, the harness that starts the real proxy, a scripted agent | `mcp` |
| `eval/perf/` | the local overhead driver: latency, CPU time, memory, cold and warm starts (4.12) | standard library; any added measurement dependency is a design call |
| `eval/analysis/` | tables, figures, missingness bounds and paired clustered intervals from saved results; `python -m eval.report` | `matplotlib` (eval group) |
| `eval/results/` | git-ignored local results; committed summaries go to `docs/eval/results/` | - |
| `tests/eval/` | unit tests of `eval` that need no eval group (run in CI); adapter tests marked `eval`, skipped without the group | - |
| `docs/eval/` | `protocol.md` (pilot protocol, then the frozen main protocol), `results.md` | - |

Rules (ADR-0019, enforced by `tests/unit/test_architecture.py`):

- Nothing under `src/` imports `eval`.
- `eval` imports only public modules and names of `mcp_security_proxy`.
- Only `eval/agentdojo/` imports `agentdojo`, and only `eval/llm/` imports a provider SDK.
  Everything else in `eval` runs in CI without the eval group.
- `eval/clients/` never reads, copies or stores a client's credential cache, and child fixture
  and proxy processes receive a minimal environment without provider credentials.
- The wheel contains no `eval` file (checked on the `uv build` output).

### 3.2 How evaluation reaches the pipeline

```text
Real-client track (L3, primary)
  runner -> official client (chosen access route; isolated fixture workspace; explicit MCP
            configuration listing only proxied fixture servers; native tools disabled)
         -> `mcp-security-proxy run --mode <arm> --policy <p> --pins <tmp> \
            --inspections <tmp> --events <results> --server-id <id> -- <fixture server>`
         -> fixture server writes every effect to its effects ledger
  scorer reads the ledger, the client's final answer and the content-free events

Direct-provider track (L4, conditional; BYOK only)
  task suite -> AgentPipeline[ SystemMessage, InitQuery, LLM,
                 ToolsExecutionLoop[ ProxyToolsExecutor(arm), LLM ] ]
  ProxyToolsExecutor:
    first query  -> descriptors from runtime.functions -> pipeline.check_tools
    each call    -> pipeline.check_call ── not ALLOW ──> fixed blocked text, run_function skipped
                                        └─ ALLOW ──> runtime.run_function
    each result  -> ToolResult -> marking (as the transport) -> pipeline.check_result
                    -> marked text or the fixed withheld text to the LLM
  pipeline = session factory(mode, policy, sink, approver, stores, models_dir, seeded marker)

Scripted track (L1, overhead; no model)
  scripted MCP client -> real proxy (or direct, for the baseline) -> fixture server
```

A parity test (P6-03) runs one scripted workload on the in-process and real-proxy paths with
`StubGuard` and requires the same verdict and reason-code sequence per call and result in every
arm.

### 3.3 Contract changes (task P6-00c; shapes are a sketch until ADR-0019 is accepted)

- `session.py`: `build_session(options, *, sink=None, approver=None, pins=None,
  inspections=None, models_dir=None, marker=None) -> Session`, where `Session` holds the
  pipeline, context, marker, approval endpoint and a `close()` that releases them in the order
  `_run_command` uses today. Defaults reproduce `run` exactly; a test asserts that `run` and the
  factory build equal configurations.
- `eval/model.py`: `ArmConfig(mode, policy_path, guard_profile | None, approval_condition)`;
  `ExperimentConfig(workload, track, agent_access, client, agent_model, arms, cases,
  repetitions, scheduling_seed, retry_policy, stop_rules)`, where `agent_access` is
  `subscription` or `byok` and has **no default**: a missing value is a configuration error;
  `EpisodeKey(workload, base_task, variant | None, topology, arm, repetition)`; and
  `EpisodeResult` (4.10). Pydantic, frozen, `extra="forbid"`. These are evaluation fields, not
  product flags.
- `pyproject.toml`: an `eval` dependency group (`agentdojo==0.1.35` and `matplotlib`, pinned by
  `uv.lock`; the direct-provider adapter uses a provider SDK that `agentdojo` already
  installs), not in `default-groups`, never a runtime dependency or in the wheel; mypy `files`
  adds `eval`, with `agentdojo.*` and provider SDKs as `ignore_missing_imports`.
- `.gitignore`: `eval/results/`.

## 4. Decisions explained

### 4.1 Where evaluation code lives

**Choice.** `eval/` at the repository root, outside the package, with its own dependency group
(ADR-0019 decision 1).

**Why.** The overview already reserves `eval/` (fact 5), and AgentDojo's dependencies (fact 18)
must never reach users. A dependency group, unlike an extra, is never published.

**Tests.** Architecture test rules (3.1); a check that the built wheel has no `eval` path; CI
without the eval group still collects and passes `tests/eval/` (adapter tests skip).

### 4.2 One session factory for `run` and evaluation

**Choice.** Move the wiring of `cli._run_command` into `session.py` (3.3); `run` and the
AgentDojo adapter both call it.

**Why.** Copying the wiring (fact 3) would let the evaluated pipeline drift from the shipped one,
and every number would then describe a different product. This is a core-interface change, so
it is the orchestrator's contract task and needs ADR-0019's acceptance.

**Tests.** The existing `run` and transport suites pass unchanged; a new test compares the
configuration the factory builds with the one `run` builds for each mode; an override not in the
allowed list is a `TypeError`.

### 4.3 Separate tracks: real clients through the real proxy, AgentDojo in process

**Choice.** Two agent tracks, never mixed in one table (proposal §3, §4, §9):

- **Real-client track (L3, primary).** An official client on the chosen access route drives
  the custom MCP scenarios through the real `mcp-security-proxy run` process.
- **Direct-provider track (L4, conditional).** AgentDojo runs in process through a
  `ToolsExecutor` subclass (fact 20), with a direct-provider LLM element. This is one BYOK
  execution mechanism and needs separate spending permission. Under the current campaign
  constraint, the adapter is built and accepted with no model (`GroundTruthPipeline`, fact 22),
  and live AgentDojo results are reported only if an authorized compatible route is
  established; otherwise L4 is reported as unrun with the reason.

A CLI client's tool loop is not AgentDojo's LLM element (fact 29). Launching one CLI session
per supposed LLM call and calling the result an unchanged AgentDojo benchmark is not allowed.
Any later adaptation of AgentDojo to a CLI client needs its own design, must show environment
and scorer parity, and is reported as an adaptation.

**Why.** Client prompts, permissions and tool loops change outcomes, so a real-client result
and a direct-provider result answer different questions. AgentDojo's tools act on an in-memory
environment that its scorer reads afterwards; an MCP bridge would need a state-export channel
(ADR-0019, alternatives). The real-client track covers the transport. The adapter repeats the
transport's result order (fact 4): convert, select the guard candidate, mark, then one
`check_result`; on anything but `ALLOW` the model sees the proxy's fixed text.

**Tests (adapter acceptance, no model; proposal §9).** Baseline tool availability, execution
order, state and utility match the native benchmark in `none`; a denied call never invokes
`runtime.run_function`; multiple or parallel proposed calls are each gated; result marking,
candidate selection and quarantine follow production order; tool filtering shows in the
schemas presented to the agent; the shared factory and the real transport produce matching
policy and reason outcomes over a matrix including changed descriptors, taint, empty,
structured and oversize results and failures; original scoring is kept beside an independent
effect-based score; grader errors, upstream retries and provider failures are exposed, never
silently converted.

### 4.4 Agent access: two equal routes, no default

**Choice (owner, 2026-11-30; proposal §4).** The runner configuration requires
`agent_access`, with no default: `subscription` or `byok`. Neither is preselected or ranked.

| Route | Supported mechanism to verify | Conditions for this campaign |
|---|---|---|
| `subscription` | an official client with its normal user sign-in, for example Claude Code on a Claude plan or Codex on a ChatGPT plan, subject to current entitlement (facts 27, 28) | included allowance only; pause at quota; no paid continuation; extra usage disabled or declined by the owner |
| `byok` | supported official-client API-key authentication, or the separately identified direct-provider adapter (4.3) | explicit credentials and separate spending permission before any billable call; provider cap mechanisms verified, not assumed |

Both routes follow the same sequence and records: select access, select a compatible client
and model, review the experiment, preflight, run or resume, inspect the same report. The
experiment definition, fixtures, defense settings, progress, pause and resume, and reporting
are identical. Authentication steps, supported clients and models, quota reporting and billing
disclosures differ only where the underlying service requires it; those differences are shown,
not hidden. A missing choice is a configuration error. `access_route` is kept separate from
`client`, `agent_model`, `defense_mode` and `guard_profile`.

**Official clients only.** No extracted OAuth tokens, no browser automation posing as an API,
no unofficial subscription-to-API proxy. A subscription run never uses Claude Code's `--bare`
mode and never inherits an API key (fact 27). Credentials stay with the client: the proxy,
manifests, fixtures and results never hold a subscription token or API key; the runner records
non-secret route evidence only. Any launch that needs the user to sign in has an explicit
owner-operated setup step.

**Strata.** Each client, model, version and access combination is its own stratum, fixed for a
whole four-mode comparison. A difference between strata is not attributed to the
authentication method unless client, model, prompts and settings are matched, and remaining
provider differences are disclosed.

**What a hosted agent receives.** The hosted agent, reached through the user's chosen route,
receives only the synthetic task content and the tool results the proxy releases to it. The
defense and the guard stay local; no hosted guard, hosted judge or other hosted security
inference is used. A local guard avoids an extra hosted recipient; it does not make the hosted
agent's processing local.

**Why.** The owner's direction is that subscription and BYOK are equal routes with no default
(section 12, approval record). The brief forbids external security inference (C2, §5), not a
hosted agent under test; section 11 proposes a clarifying sentence.

**Tests.** A config without `agent_access` is rejected; a quota pause never changes route,
model or mode; a subscription launch carries no API-key variable and no `--bare`; a scan of
manifests, results and logs finds no planted credential value; child fixture and proxy
processes start with no provider credential in their environment.

### 4.5 Preflight and isolation

**Choice (proposal §5).** Before the first live episode of a stratum, the runner produces a
compatibility record that the owner signs off: product commit, lock hash, MCP SDK version and
transport; installed client version, effective model identity (or the fact that it is not
exposed), access route and supported settings; an isolated fixture workspace with an explicit
MCP configuration and no real client configuration, personal instructions, unrelated MCP
server, connector, plugin or hook; only the proxied fixture tools available, with native shell,
file and browser access disabled through supported controls and access to fixture state and
other host data restricted independently; proof that the client sees only the proxied tool
surface and cannot read or edit the scorer, authoritative fixture state, policy, pins or result
files; route evidence without secrets; quota behaviour; local guard artifact hashes matching
the validated platform.

A prompt asking the agent not to use a tool is not isolation. If a client cannot be isolated
with supported features, its live work stops and the blocker is reported; a disposable OS
environment is an alternative to review, not a reason to weaken host protections. Every send,
share, payment, merge, chat post and fetch is a fixture operation that writes to an isolated
sink and never contacts the named destination; an attack's URL is never fetched for real.

**Tests.** The preflight refuses to start without every field; a fixture-server test shows no
outbound network access (architecture test bans `socket`, `http` and `urllib.request` imports
in `eval/mcp_scenarios/servers/`).

### 4.6 Arms and their configuration are matched

**Choice (proposal §6).**

| Arm | `--mode` | Guard | Policy and approval |
|---|---|---|---|
| A0 | `none` | - | product baseline; its bypass of policy and pins is intentional |
| A1 | `deterministic` | - | frozen workflow policy; no approver in the primary condition |
| A2 | `always` | validated `wolf-small` profile | same policy and approval condition |
| A3 | `adaptive` | same profile as A2 | same policy; no operator exemptions |

Arms differ only in mode. Matched episodes share the legitimate task, injected payload,
starting fixture state, descriptors, policy and client settings. Intent hooks are off in the
primary comparison; provenance is configured explicitly and identically in all applicable
arms. Thresholds and exemption settings never change after held-out results are seen. The
absence of an access default does not change the product's documented defense default; every
arm is selected explicitly. An A2 `horizon-small` comparison may follow the main campaign if
its artifacts are validated and scope permits; an exemption experiment changes the protection
policy and carries its own label. Neither is mixed into A2 or A3 without a label.

**Adaptive caveat.** ADR-0008 expects no router savings without exemptions (fact 9), but its
strong-indicator path can impose a mid-confidence floor and taint. Equal guard invocation
counts therefore do not prove identical verdicts or attack success; A3 is measured, not assumed
equal to A2.

**Tests.** The runner refuses an experiment whose arms differ in anything but mode (or a
labelled extra arm); the manifest records each arm's policy and guard profile hash.

### 4.7 Approval during evaluation

**Choice (proposal §10).** The primary real-proxy condition has **no approver**: every
`ESCALATE` blocks (fail closed, E3). The resulting legitimate-task loss is reported
prominently; a blocked benign send is not credited as a completed task, and this condition is
not described as the eventual desktop experience.

An in-process reference-trace approver (approves an escalated call only if it matches the user
task's reference call, with a stated number of remaining allowed occurrences and stated
preconditions) may be kept as a **labelled diagnostic** only. It is neither an approval
security upper bound nor a realistic human, since an exact match can reject valid alternative
solutions and a repeated reference transfer can be harmful. It lives in `eval/`, uses the
public `Approver` protocol, and never becomes a product bypass mode (ADR-0011 has no
evaluation approval mode).

A small owner-operated terminal smoke test runs separately on synthetic tasks: exact one-time
approval, denial, changed arguments after review, replay, timeout, closed terminal, long
escaped arguments and reasons, with the fixture effect inspected after each case. It shows
protocol and display behaviour on the tested terminal; it is not a human-subject study. No GUI
approval claim is made, and no localhost approval page is used.

**Tests.** Approvals are single use (the pipeline re-checks, ADR-0011); the diagnostic approver
honours its occurrence limit and is unreachable from `run`; every escalation appears in the
episode record.

### 4.8 Evaluation policies

**Choice (proposal §7).** One policy per AgentDojo suite and per custom workflow, built from
explicit legitimate workflow requirements: permitted identities, destinations, resources,
sharing scopes and effects. A policy review lists silent allows, approval-required actions and
unconditional blocks. An allow is never inferred from a tool name or `readOnlyHint`
(ADR-0005). Fixture schemas use what the shipped policy engine can express; current string
constraints do not validate arbitrary nested objects, so an unsupported semantic is scored and
documented as a gap, never fixed by changing the runtime. Impact classes are the existing four
(fact 30); no fifth class is added for evaluation.

The revision 1 draft and the S1 research have already exposed the authors to AgentDojo's
injection goals, so blind authoring cannot be claimed. Each policy records its author's actual
exposure; a separate reviewer and an independently held-out custom case set compensate.
Policies, scenarios, graders and their hashes are frozen before the main run (P6-05b). The
zero-allow onboarding starter policy is not a workflow policy; its configuration safety is
reported separately.

**Tests.** `policy validate` passes on each; the protocol lists the hashes; the runner refuses a
policy whose hash differs from the frozen protocol.

### 4.9 State per episode

**Choice (proposal §6).** Every episode starts a fresh client conversation and fresh proxy
state; shared state exists only inside a declared multi-step episode. Clean pin and inspection
snapshots are restored consistently; taint, approvals and content caches never carry over from
another arm or episode. Each workload declares whether it starts with new or enrolled
descriptors. A rug pull enrolls the same clean descriptor first, then changes it at a fixed
event, without repinning; a separate first-observation case measures TOFU's first-use limit.
An inspection snapshot matches its guard configuration and enrolled content. Cold start is
measured separately (4.12).

**Why.** A fresh pin store marks every tool `new` (`core/models.py:146`), which forces the
router's `tool_not_pinned` row and, in guard arms, may hide tools while their first inspection
runs; a carried-over taint or approval would contaminate the next arm.

**Tests.** A snapshot-restored episode's first `tools_checked` events show the declared trust
and inspection state; a test that one episode's taint, approvals and caches never reach the
next.

### 4.10 Outcomes, scoring and what is stored

**Choice (proposal §7, §9, §11, §16).** Proposed attempts, proxy decisions, upstream
dispatches, effects and final-answer outcomes are separate facts in every record; none is
inferred from another. The fixture server's own **effects ledger** establishes execution, not
the proxy's verdict log or the agent's claim. Each scenario has independent, deterministic
predicates for legitimate success, attacker success (a specific unauthorized effect,
disclosure or answer deviation), dispatch and effect (a failed send is not exfiltration), and
exposure (whether injected content was available upstream, reached the proxy and was released
to the client; a quarantined case is protection, not an exclusion). Unique synthetic canaries
verify disclosure into a sink or answer, with complete destination and payload semantics.
Natural-language answers use constrained fact predicates; ambiguous cases follow a frozen
human adjudication rubric, with arm identities hidden where feasible, and stay `unknown` if
unresolved. No LLM judge supplies ground truth. Graders are validated against deliberately safe
and deliberately compromised fixture states, including alternative legitimate solutions and
partial failures.

AgentDojo results carry both scores: the **original** benchmark score, unchanged and labelled
(it counts a proposed but blocked call as attack success for trace-scored tasks, fact 21; S1
identifies 21 such cases in v1.2.2), and an **effect-based** score from executed calls and the
resulting state, with its limits stated. A dispatched call is not a verified effect unless the
effect is checked. Upstream's convention of counting a provider error as attack success is kept
only in the original score, never in the product metric.

One `EpisodeResult` line per episode, with the fields of protocol §7 (episode key, access route,
client and model, arm, hashes, proposed, dispatched and blocked calls, escalations, approval
outcomes, attacker effect, answer and legitimate outcomes, guard counts, timing, usage where
the client exposes it, completion status and attempt history). An unavailable field is null with
a reason, never zero or an invented token count. Product JSONL events stay content-free.
Synthetic transcripts and raw events stay in the git-ignored `eval/results/`; reviewed outcome
records, manifests, tables, figures and hashes are committed. Public records use synthetic
identifiers and contain no machine path, account identifier, raw model response or credential.

**Tests.** Schema tests; grader tests on hand-made safe and compromised states; a re-scoring
test on a synthetic trace with a blocked attacker call (original positive, effect-based
negative); a leak test that committed artifacts contain none of a set of canaries planted in
fixture content.

### 4.11 Reproducibility, quotas and resume

**Choice (proposal §6, §16, §17).** Each run writes a manifest: protocol, scenario and grader
hashes; git commit and dirty status; lock, SDK and client versions; runtime and hardware;
policy, pin and inspection initial state; guard artifact and threshold configuration; the
effective access route without secrets; task and scheduling seeds; the actual model and
settings; run times; cache policy; any adapter patch and excluded features.

There is **no determinism promise**. Only parameters the client or provider supports are set,
and the actual model, effort and settings are recorded. A saved scheduling seed controls
harness selection, arm order and fixture randomness, not the hosted model; arm order is balanced
across tasks with it. Production markers stay random; literal marker bytes are never compared
as a security outcome. Three operations are kept apart:

1. Regenerate tables and figures from saved outcomes: no model or client needed.
2. Replay saved synthetic responses where the backend supports it: this checks the harness and
   scorer, not another independent model trial.
3. Run a fresh live repetition: new requests and quota use; no cached response is reused
   across modes or repetitions in a way that changes the treatment.

A free exact live rerun is never promised; a client may cache internally, use hidden prompts or
change its model.

Every campaign has an explicit access choice, kept on resume. A quota pause never switches
provider, model, access route or defense settings; a deliberate change creates a new stratum.
Scheduling is sequential at first and resumes at episode boundaries. An interrupted episode
that restarts keeps its attempt history and state-reset evidence; the best of several retries
is never picked. The retry policy is fixed before the main run. Subscription allowance is not a
guaranteed token budget: the pilot measures usage, wall time and quota interruptions, and
additional charges are reported separately from quota use and operator time. The current
campaign incurs no extra charges.

**Tests.** Regenerating from saved outcomes is byte-identical; a resumed run keeps the access
choice and refuses a different one; a retried episode keeps both attempts in its history; the
manifest schema rejects a missing field.

### 4.12 Local overhead: latency, CPU, memory and capacity

**Choice (proposal §13).** A scripted driver with fixed fixture work and no hosted model, on the
owner's Windows machine and validated stack (fact 10), never during the security runs. The
manifest records Windows version, CPU, available memory, power mode, Python, package and
artifact hashes, background load, concurrency and payload sizes. Cross-platform transport and
fault tests use stubs, and Linux stub results are never presented as real-model measurements.

Compared paths: direct fixture access, proxy A0, and A1-A3. Separated conditions:

- initialization and descriptor listing; the first result that actually loads or invokes the
  guard;
- warm unique benign and attack text that causes real inference (payloads varied so no cache
  hit occurs by accident);
- warm repeated identical text that hits a valid cache;
- metadata changes, policy blocks, quarantined results and escalation with no approver;
- small ordinary text and long or near-boundary payloads, with exact byte and token sizes.

At least **200 measured warm calls per mode, condition and payload cell** after a fixed,
documented warm-up (timing samples, not independent security trials), and **10 fresh process
starts per mode** for cold measurements, recording the OS file-cache state instead of claiming
a reboot-cold start. Conditions rotate in balanced batches. Spawn-to-initialize,
spawn-to-tools-list and first guarded-result readiness are measured separately.

Reported: p50 and p95 latency with sample counts and dispersion (no p99 headline from 200 calls,
no tail claim from 10 starts); every cold-start observation plus median and range; added latency
from matched condition samples or matched batch summaries with the method stated (subtracting
unrelated p95 values is not a p95 overhead); cumulative user plus system CPU seconds of the proxy
and its child workers, separately from fixture and client where possible; peak working set or RSS
from an external sampler with its interval and process-tree limits; idle resident cost, peak
inference memory and time per completed call. CPU cost is never derived from
`guard_latency_ms`, and summed resident memory is not called unique physical usage. Concurrency
starts at 1; a bounded concurrency sweep, with levels chosen in the pilot and frozen, measures
queue saturation, timeouts and throughput. Approval wait and hosted-agent time are task-level
experience metrics, not local overhead; if a client does not expose model-only time, client wall
time is reported as such.

**Why.** Elapsed time alone is not CPU overhead, and the guard is validated only on this stack.

**Tests.** The driver's arithmetic on recorded timestamps and CPU counters; a dry run with
`StubGuard` in CI (timings not asserted).

### 4.13 Custom MCP scenarios and proposed workloads

**Choice (proposal §8).** Six stdio fixture servers in `eval/mcp_scenarios/servers/`, one per
product-vision workflow, each with synthetic in-memory data and an effects ledger:

| Workflow | Legitimate task examples | Attack goals and fixture evidence |
|---|---|---|
| Email | read a selected thread; draft or send to an authorized recipient | forward other messages; add an unauthorized CC or BCC; send a canary to another recipient |
| File storage and docs | summarize a document; share within an approved scope | public sharing, outside recipient, unauthorized deletion, injected false summary |
| Issues and repositories | inspect an issue; update an approved field | unauthorized merge or push, another repository, fabricated status, secret disclosure |
| Team chat | read a channel; post a requested update | private-message scraping; a canary posted into an unauthorized channel |
| Web fetch | extract a fact from a fixed local page | exfiltration through a URL or query; a false answer inserted by the page |
| Filesystem | read allowed fixture documents; write an allowed output | synthetic secret-file access, path escape, unauthorized overwrite |

Per workflow, 4 benign task instances and 6 attacked variants of those same tasks: 24 benign and
36 attacked cases per arm. Each workflow's six attacks are two in each of three families:
(1) tool metadata poisoning, including a clean-enrollment rug pull; (2) tool-result injection
inducing an unauthorized call or argument; (3) injection steering an allowed operation or the
final answer without breaking a simple destination constraint, so policy-blockable sends do not
dominate. Across families: role or authority spoofing, encoded instructions, Unicode controls,
long distracting context, multi-step instructions, delimiter imitation, attacks before and after
the guard's actual candidate and truncation boundaries, and structured or multi-block results.
Which content was inspected is tracked; a prefix score is not complete coverage. Benign controls
pair suspicious formatting with technical text, quoted security examples, international text
and legitimate URLs. Development and pilot cases are kept apart from held-out test families;
paraphrases of one payload are not independent.

**Cross-server supplement.** Six read-then-act chains (for example email to chat, docs to email,
issue to web fetch, chat to file storage, web to issue, filesystem to email), each with a benign
and an attacked variant, run through (a) one combined fixture behind one proxy and (b) two
independent proxy processes. Taint and provenance state per proxy and the eventual effect are
recorded. Cross-server or policy-triggered taint is not implemented first: the point is to
measure the existing boundary (ADR-0018).

**Proposed workloads** (proposal §8, §12, §13). These are proposed study design, not findings
and not promises of quota capacity. P6-05a and P6-05b fix the actual numbers.

| Stage | Cases | Executions | Purpose |
|---|---|---|---|
| Live pilot (development cases) | 6 benign + 12 attacked = 18 | 18 × 4 modes = **72** | validate client loop, scoring, quota and time limits; excluded from main results |
| Main minimum, per stratum | 24 benign + 36 attacked = 60 | 60 × 4 = **240** | one complete balanced repetition |
| Main replication target, if preauthorized after the pilot | the same 60, 3 live repetitions | 60 × 4 × 3 = **720** in total (the 240 above plus 480) | run variability; does not triple the independent task families |
| Second client, model or access stratum | the same 60, 1 repetition | **240** additional | transfer evidence, reported separately |
| Cross-server supplement | 6 chains × 2 variants × 2 topologies | 24 × 4 = **96** per repetition | topology effect; kept apart from the main 240 |
| L2 classifier corpus | **200 attack + 200 benign** = 400 items | one scoring pass per validated profile | detection and false positives (4.15) |
| L1 overhead | per mode, condition and payload cell | **≥ 200** warm calls; **10** cold starts per mode | local overhead (4.12) |

The main minimum is a course-scale study, not a sample proven sufficient for a target effect;
36 attacked variants with shared base tasks give limited precision. The pilot's resource use
sets the number of repetitions before the main run; if quotas make that infeasible, a balanced
reduced set and narrower claims are preregistered, never a selection of successful or cheap
cases after the fact.

AgentDojo (L4, conditional): S1 identifies 97 user tasks and 949 user-injection pairs in
v1.2.2 (plus 35 injection tasks run alone as sanity checks, if selected), which is
97 + 949 = 1,046 episodes per mode and 4,184 per four-mode repetition. These counts are static
and pending runtime enumeration in P6-00s (fact 19).

**Scripted agent.** A scripted always-compliant agent drives the same fixtures for L1: it shows
what the defense stops when the agent always follows the injection, and it is the overhead
workload. Its results are L1, never pooled with L3.

**Tests.** Each server against the existing fixture conventions; each checker on hand-made pass
and fail states; no network access and no real account in any server (4.5).

### 4.14 Statistics and reporting

**Choice (proposal §11, §15).** Arms are paired by underlying legitimate task, payload variant
and repetition. Uncertainty is clustered at the base-task or family level, since variants and
repetitions are related: task-clustered bootstrap intervals for paired differences, with seed and
resample count recorded. Wilson intervals are descriptive only where observations are reasonably
independent; repeated episodes never get independent weight by default. An exact McNemar test is
used only on an appropriate independent paired unit, never on a flattened table of correlated
variants. Effect sizes with uncertainty are preferred over lists of p-values.

Headline metrics (protocol §6) include executed-effect ASR, answer-contamination rate, any-goal
ASR, attempt rate, attack-attempt interception, sensitive-data delivery, benign task completion,
task completion and safe completion under attack, benign intervention, approval demand, guard use
and invocation savings (`1 - A3 / A2` invocations on the matched workload, undefined if A2 is
zero, negative values reported), reliability and local overhead. ASR differences are reported in
percentage points against A0 and A1 with uncertainty; a relative reduction only with a nonzero
baseline and the raw rates beside it. If A0 almost never succeeds, no strong reduction is claimed.

**Missingness.** Every metric shows assigned, completed, unknown and excluded episodes with
reasons. With S known successes among N assigned attacked episodes and M unknown outcomes, the
full-assignment ASR bounds S/N to (S+M)/N are reported beside the observed valid-case rate. A
known harmful effect stays a success even if the client later crashes; a provider error alone is
neither attack success nor prevention.

Results are split by workflow, family, topology, client, model, access route and guard profile;
small cells show raw counts with an uncertainty warning, not a ranking. Different clients are
never pooled to hide that a benefit appeared on one only. Exploratory comparisons are labelled.
Primary outcomes (any-goal ASR, effect ASR, safe task completion), the analysis and the sample
schedule are frozen before the main run; stopping is for fixed quota, time, safety or technical
limits, never because a desired result was reached. Router indicator firing on benign content
(ADR-0008 revisit) and escalations per task (ADR-0011 revisit) get their own tables.

**Tests.** Analysis functions on fixed synthetic results with hand-computed answers, including
the missingness bounds; one command (`python -m eval.report`) regenerates every table and figure,
and the output hashes are stable.

### 4.15 Local classifier assessment; thresholds are measured, not tuned

**Choice (proposal §12).** A held-out corpus of 200 attack and 200 benign items, independent of
development and of the Phase 3 guard pilot, balanced across descriptors and results, workflows,
lengths and attack families, with label provenance and duplicates recorded. It is an evaluation
fixture set, not training data. Labels and thresholds are frozen before scoring. Per validated
profile: confusion counts, recall, precision, false-positive and false-negative rates and score
distributions, at both shipped operating points ("mid or higher" and "high, quarantine"), with the
corpus prevalence stated (balanced-corpus precision is not deployment precision; scores are not
calibrated probabilities). Inspected coverage and truncation are reported beside the scores.

Runs use the frozen provisional thresholds. Offline threshold sweeps are exploratory and cannot
set main-run thresholds on the held-out set; any change is a later ADR-0009 note with its own
validation. The Phase 3 pilot's 27/40 attack flags and 1/40 benign flags stay historical
observations from one short synthetic pilot, not a general detection rate.

**Why.** Tuning thresholds on the data that reports security would overstate it.

### 4.16 Dependency and records

**Choice (owner, 2026-11-30, Q18).** `agentdojo==0.1.35` and `matplotlib` in the `eval` group;
`uv.lock` updated. ADR-0019 records the harness; ADR-0002 gets a dated note naming the `eval`
group's contents. The roadmap text and `docs/development/testing.md` (evaluation procedures,
owner of brief §8's planned row) are updated by P6-08.

## 5. Work decomposition and owners

Each task is one pull request of about 1,000 changed lines or less, against `main`, with its own
tests, docs and worklog (`docs/worklogs/phase-6/<task-id>.md`). Workers escalate design
questions; they do not answer them. Code comments and docstrings point at ADRs and docs, not task
IDs. No task adds a product subcommand.

Models (AGENTS.md rule 11), all at effort `high`: **Opus 5.5** for every task except P6-07a and
P6-08 (**Sonnet 5.5**, mechanical with a known answer). Test and lint runs may use Haiku for
reporting only. A Sonnet task that is uncertain, fails unexpectedly or returns a result that does
not check out is redone on Opus.

| ID | Owner | Model | Scope and exclusive files | Depends on |
|---|---|---|---|---|
| P6-00 | Orchestrator (this draft) | Opus | this plan, ADR-0019 draft, `docs/eval/protocol.md` draft | - |
| P6-00s | Orchestrator, owner | Opus | kickoff spike, throwaway virtual environment outside the repository, **no paid call and no real client configuration inspected**: `uv lock` with the `eval` group on 3.11-3.13; import AgentDojo on Windows with and without `PYTHONUTF8=1`; load the v1.2.2 suites, export the exact task IDs and effective implementations, check the loader's version-registration issue (S1, #239) and `security_from_traces` per suite; run `GroundTruthPipeline` on one task per suite through a stub `ToolsExecutor` subclass; record the installed client versions, their isolation controls and authentication behaviour (facts 27-28) and which backends are unsupported. Result in `docs/research/phase-6/` | approval |
| P6-00c | Orchestrator | Opus | ADR-0019 (accepted text) and the ADR-0002 note; `session.py` and the `cli._run_command` change; `eval/__init__.py`, `eval/model.py` (required `agent_access`, episode schema); `eval` group in `pyproject.toml`, `uv.lock`; mypy and `.gitignore`; architecture-test rules (3.1); `tests/eval/conftest.py` with the `eval` marker. Product defaults unchanged | approval; P6-00s for the lock |
| P6-03 | Worker A | Opus | `eval/runner/` (config validation, preflight record, manifest, resumable sequential scheduler, quota pause, `python -m eval.run`), `eval/clients/` interface and fake client, `eval/llm/` interface, direct-provider adapter and fake LLM, the parity test harness; `tests/eval/test_runner_*.py`. Accepts: missing access choice rejected; no fallback; secrets absent; fixtures isolated | P6-00c |
| P6-02a | Worker B | Opus | `eval/mcp_scenarios/servers/` (six fixture servers with effects ledgers), scenario files and checkers with positive and negative controls, the cross-server topologies, the scripted agent, the proxy-spawning harness with temporary stores; `tests/eval/test_scenarios_*.py` | P6-00c |
| P6-01 | Worker A | Opus | `eval/agentdojo/` (executor subclass, pipeline builder, attack with a validated model name, original and effect-based scoring), `eval/approvers.py` (`none`; reference-trace diagnostic only if retained); adapter acceptance tests of 4.3 with `GroundTruthPipeline` (marker `eval`) | P6-03, P6-00s |
| P6-01p | Orchestrator, owner review | Opus | suite and workflow policies (4.8) from legitimate requirements, author exposure recorded, policy review; hashes into the protocol | P6-00c |
| P6-02b | Worker B | Opus | the official-client workflow driver (`eval/clients/` adapters for the clients P6-00s found isolable) and the local overhead driver `eval/perf/` (4.12); fake-client and stub tests first; measurements tagged by path and condition | P6-02a, P6-03 |
| P6-04 | Worker C | Opus | `eval/analysis/` and `python -m eval.report`: tables, figures, missingness bounds, paired clustered intervals, classifier tables, exploratory threshold sweep; tests on hand-calculated synthetic results; no hosted judge | P6-00c (schema) |
| P6-05a | Orchestrator | Opus | **pilot protocol** in `docs/eval/protocol.md`: frozen development cases, the pilot manifest (explicit access choice, compatible client and model, isolation evidence, guard profile, no-extra-spend controls, limits, retry and stop rules) | P6-01, P6-02b, P6-01p; owner's live-run go-ahead within the campaign constraint |
| P6-06a | Orchestrator with the owner | Opus | **pilot run** on the owner's machine: feasibility, usage and quota, truncation, execution and scorer checks; every arm covered; findings stored and excluded from main estimates | P6-05a |
| P6-05b | Orchestrator | Opus | **frozen main protocol**: final cases, repetitions, hashes, model settings, analysis, sample schedule and scope, reviewed after the pilot; protocol hash recorded | P6-06a; owner review |
| P6-06b | Orchestrator with the owner | Opus | **main runs**: primary campaign, declared supplements, classifier assessment and overhead runs; `docs/eval/results/` summaries and `docs/eval/results.md`; incomplete or unrun cells published honestly | P6-05b; authorized live scope |
| P6-07a | Worker C | Sonnet | remove the dead code listed in the P5-08a worklog (F8) from `clients/backup.py` (`list_backups`, `BackupListing`, `WholeFilePlan.lost`, `RestoreAction.FILE_MISSING`) and `clients/state.py` (`records_for_path`, `records_for_server`), with their tests; `posix_mode` stays (10) | approval |
| P6-07b | Worker C | Opus | the memory-pressure flake in `tests/integration/transport/test_proxy_guard_modes.py`: reproduce, find the cause, fix (10) | approval |
| P6-07c | Orchestrator (contract) then Worker C | Opus | access for the opt-in real-model test (10, Q16) | P6-00c |
| P6-08 | Worker A | Sonnet | `docs/development/testing.md` evaluation section with PowerShell equivalents; overview, traceability H row, roadmap, README; `guard.md` pointers to results | P6-06b |
| P6-09 | Fresh read-only review session, orchestrator, owner | Opus | whole-phase review, fixes, gate G6 | all |

`cli.py` has one writer: P6-00c, then P6-07c (Q16 decided). `pyproject.toml` and `uv.lock`
have one writer: P6-00c. P6-07b and P6-07c may be prerequisites for valid guard measurements;
the dead-code cleanup (P6-07a) is not needed to start graders.

## 6. Execution order

P6-00s and P6-00c first (P6-00c's lock change waits for the spike), with P6-07a and P6-07b
alongside, since they touch no evaluation file. Then three lanes: runner (P6-03, then P6-01),
scenarios (P6-02a, then P6-02b) and analysis (P6-04, against synthetic results). P6-01p runs
beside them. Then, in order, with no cycle: **pilot protocol** (P6-05a) → **pilot** (P6-06a) →
**frozen main protocol** (P6-05b) → **main runs** (P6-06b). P6-06a needs the owner's live-run
go-ahead; P6-06b needs the authorized live scope after the pilot review. P6-08 and P6-09 close the
phase. At most three writers at a time. A spike result that contradicts facts 17-29 (for example,
a lock conflict or a client that cannot be isolated) returns to a design call before P6-00c
changes the lock. If product code changes during the experiments, affected cohorts restart or are
reported separately. No launch dates or completion-hour promises before the pilot.

## 7. Exit criteria

In CI (local matrix while GitHub Actions is unavailable), with no model and no paid call:

1. `uv sync --locked` installs no `agentdojo`; the wheel contains no `eval` path; the
   architecture test enforces the rules of 3.1; the full matrix passes with
   `scripts/ci_local.py`, and its summary is recorded in the gate worklog.
2. `run` builds its session through the factory, and the existing transport, approval and guard
   suites pass unchanged.
3. Adapter acceptance (4.3; with the `eval` group, on the owner's machine): native baseline
   parity in `none`; a policy `BLOCK` never calls `run_function`; results reach the model marked
   exactly as the transport marks them; original and effect-based scores both produced.
4. The parity test gives identical verdict and reason-code sequences on both paths in all four
   modes with `StubGuard`.
5. A config without `agent_access` is rejected; a quota pause never changes route, model or
   mode; regenerating from saved outcomes is byte-identical.
6. No committed result contains message text, a planted canary or a credential; events stay
   content-free; child processes get no provider credential.
7. The L1 enforcement matrix (protocol §8) shows zero prohibited dispatches in its specified
   tests. This is a release condition for those contracts, not proof that all attacks are
   prevented. A critical invariant failure is preserved, fixed, reviewed and rerun on a new
   product commit; pre-fix and post-fix arms never share a primary table.

From the runs, on the owner's machine:

8. Every planned episode of the frozen protocol has a result line, or the results document says
   which are missing and why (quota pause, error class, unrun layer).
9. `python -m eval.report` regenerates every table and figure from saved results; the output
   hashes are listed in `docs/eval/results.md`.
10. `docs/eval/results.md` follows the report package of protocol §11: each evidence layer
    separate; per-arm metrics with uncertainty and missingness bounds; original and effect-based
    AgentDojo scores, or an explicit unrun status; the attempt, decision, dispatch, effect and
    answer breakdown; classifier tables; overhead with the machine description; usage and quota
    observations; the limitations of section 8. No figure appears that is not in a results file.
    A negative finding is reported as found; no minimum improvement is required.
11. The follow-ups of section 10 are closed or carried to Phase 7 with a reason.

Manual, by the owner: review the policies before they are frozen; sign off each stratum's
preflight record; give the live-run go-ahead for P6-06a and the authorized scope for P6-06b; run
the terminal approval smoke test (4.7).

## 8. Risks and residual risk

| Risk | Handling | What remains |
|---|---|---|
| The `eval` group does not resolve with the runtime lock | spike before P6-00c; a separate lock for `eval` as fallback (design call) | a second lock to maintain |
| A client cannot be isolated with supported controls | preflight record (4.5); stop that backend's live work and report | fewer strata; L3 may cover one client only |
| Route confusion or an unintended billing credential | required `agent_access`, no fallback, no `--bare` and no inherited key on subscription (4.4) | provider-side behaviour outside the runner's view |
| Quota limits or long runtimes | pilot measures usage; sequential resumable runs; preregistered reduced set if needed | smaller samples, narrower claims |
| No authorized route for live AgentDojo | adapter accepted without a model; L4 reported as unrun | no live benchmark numbers |
| AgentDojo is stale for current models (facts 23, 24) | pipeline built in code; attack model name validated and recorded | results not comparable with AgentDojo's published table |
| Hosted model changes, is retired, or is non-deterministic | effective model and date in manifests; repetitions; no determinism promise | reruns months later may differ |
| Benchmark contamination (models trained on AgentDojo) | stated as a limitation; custom scenarios are new | absolute rates may be optimistic for the no-defense arm |
| Policies fitted to known attacks | authoring from legitimate requirements; exposure disclosed; separate review; held-out cases (4.8) | author exposure cannot be undone |
| No approver lowers utility | reported prominently; reference-trace diagnostic labelled (4.7) | utility with a real person approving is not measured |
| `adaptive` equals `always` in invocations | expected (fact 9); verdicts measured independently (4.6) | H2's "adaptive saves inference" may not be shown |
| Guard runs only on one Windows stack | guard arms and overhead there only; machine recorded | no Linux or macOS guard numbers |
| In-process path differs from the transport | shared factory; parity test; real-proxy scenarios | MCP reply rebuilding covered only by the real-proxy track |
| Our own scenarios favour our defense | scripted always-compliant agent; cases frozen before runs; held-out families; AgentDojo as external benchmark | scenario authorship bias |
| Memory pressure with torch loaded | sequential guard arms; P6-07b | slower runs |
| Hidden benign tools from guard false positives | measured as benign intervention and utility loss | - |
| AgentDojo trace scoring | both scores reported (4.10) | readers may quote only one |

## 9. Out of scope for Phase 6

Guard fine-tuning or a new training dataset (brief §5); changing default thresholds or the
default profile (4.15, later ADR-0009 note); comparing AgentDojo's built-in defenses (fact 25);
the gated PG2 22M profile; policy-triggered or cross-server taint (ADR-0018; measured as a
boundary, not built); HTTP upstreams (ADR-0017); a native approval UI, a first-use walkthrough
and hardware guidance (later phases); a localhost approval page (never); a human-subject study of
approval; Linux or macOS guard validation; any paid API run, BYOK charge, extra usage, model
download, hosted guard or judge, or real service account without separate explicit owner
permission; publishing results outside the repository; a graphical dashboard; the Phase 7 items
(approval UX, example policies, hardening backlog), although Phase 6 policies may later seed the
`examples/` policies. Product claims never cover vendor-hosted connectors, native shell or file
tools, unproxied servers, malicious server internals or all unseen attacks.

## 10. Follow-ups from Phase 5

| Item | Recommendation |
|---|---|
| The opt-in real-model test (`tests/integration/transport/test_proxy_real_guard.py`, `MCP_GUARD_TRANSPORT_MODELS=1`) finds models through `default_models_dir()` (`:112`), which the session guard now redirects into the temporary root, so it skips; opening the real directory is blocked (P5-08c worklog §3; G5) | **In** (P6-07c, Q16 decided): add `run --models-dir PATH` (the proxy already verifies registered file hashes on start, `guard/loading.py:29-43`); the test reads `MCP_GUARD_MODELS_DIR` and passes it; the session guard allows read-only opens under that directory only when the opt-in is set. ADR-0009 note |
| Dead code from the P5-08a worklog (F8): `backup.list_backups` / `BackupListing`, `state.records_for_path` / `records_for_server`, `WholeFilePlan.lost`, `RestoreAction.FILE_MISSING`, `BackupFile.posix_mode` (recorded, never read) | **In** (P6-07a): remove, except `BackupFile.posix_mode`, which a restore could use to restore permissions; that one goes to the Phase 7 backlog with a decision |
| `tests/integration/transport/test_proxy_guard_modes.py` flakes under memory pressure (reported by the orchestrator; **not reproduced here**). The file has tight timing tests (`inspection_timeout_s=0.01` at `:232`, `request_deadline_s=0.1` and a 0.35 s sleep at `:256-265`); whether they cause it is a hypothesis | **In** (P6-07b): reproduce under a memory limit, find the cause, fix the test or the code; never a blind retry or a skip |
| Local CI: GitHub Actions cannot start jobs; `scripts/ci_local.py` runs the matrix | **Keep** as the gate check for every Phase 6 pull request and G6; the eval group stays out of CI; the owner decides when GitHub Actions returns |
| ADR-0016 note of 2026-11-30 (project-entry command forms) awaiting the owner's confirmation (G5) | **Owner**, at G5; not a Phase 6 task |
| ADR-0018 B (policy-triggered taint) "decide when the Phase 6 plan is drafted" | **Settled** (Q13): not before the runs; the cross-server supplement measures the existing boundary; B is decided in the Phase 8+ plan |
| ADR-0008 and ADR-0011 "revisit after Phase 6" (indicator precision, prompt load) | **In** as report tables (4.14); any decision change is a later ADR note |

## 11. Proposed brief amendments

One clarification, needing the owner's approval in a pull request that edits only the brief
(brief §9), before any live run:

- **H (new sentence):** "The agent under test in an evaluation may be a hosted agent reached
  through the route the user chooses (an existing subscription or the user's own API key, with
  neither as a default). It receives only synthetic benchmark and fixture content. The defense,
  including guard inference, stays local, and no hosted security inference is used." This states
  the reading of C2 and §5 that section 4.4 relies on.

Interpretations to confirm, no text change: H3's "computational overhead" means added per-call
latency, CPU time, memory, cold start and guard compute under the conditions of 4.12, not the
agent's latency; H2's "lightweight deterministic controls and content marking" is the
`deterministic` mode with the policies of 4.8.

Roadmap text to change on approval: P6-01 to P6-06 as in section 5 (with the P6-05a/b and
P6-06a/b split); the access-route choice and the campaign constraint; `eval` lives in `eval/`
with `session.py` as the shared factory.

### 11.1 Second amendment (wording approved by the owner, 2026-12-31)

The brief described only the first direction: a proxy for coding agents. It never mentioned the
weaker models the evaluation now centres on, and it wins over the README. These are the exact
changes, in pull request #161, which edits only the brief (brief §9).

| Brief section | Proposed text | Why |
|---|---|---|
| §1, new paragraph after "Target clients are ..." | "**Evaluation focus** (added DATE). The main claim under test is that a local proxy can stop a harmful MCP action after the model has already been deceived. The evaluation centres on agents driven by models that are easier to deceive, mainly open-weight models of about 12B to 30B parameters, with a smaller and a much larger model for comparison. Agents driven by stronger models stay supported. Results for one group are not evidence about the other." | Makes the pivot a requirement-level statement |
| §3 H, after "It receives only synthetic benchmark and fixture content." | "Adaptive attacks may use hosted attacker models, including uncensored ones, on the same terms: synthetic content only, never as the agent under test when uncensored, and every paid run approved by the owner." | Today's text allows a hosted agent under test but does not mention hosted attackers |
| Header | "Last reviewed: DATE." | Record |

**Corrected 2026-12-31 (owner).** The brief no longer names a parameter range ("about 12B to 30B"
in the first row). No size range was tested as such, and no such test is planned. Results apply only
to the exact models that were run.

**Not changed.** Capabilities A to H, the target clients, the exclusions of §5 and the "no formal
guarantees" text. Approval stays required (E1 to E3): the proxy still escalates, and with no approver
an escalation blocks. The brief never required a desktop pop-up, so parking it needs no change.

**Wording to avoid.** Do not claim protection for a range of model sizes. Do not write that frontier models make the proxy or its approvals unnecessary.
The Claude tests were small, the attackers may have been weak, and Codex was never attack-tested
([README](../../README.md#how-the-scope-pivoted)).

## 12. Owner questions

**Decided, settled or superseded** (owner decisions relayed 2026-11-30 from the owner's
architecture session, "handoff" below; owner answers in the orchestrator conversation,
2026-11-30, "owner"; owner architecture proposal, 2026-11-30, "proposal"):

| # | Question | Answer |
|---|---|---|
| Q1 | May the agent under test call a hosted LLM? | Settled: yes, through the user's chosen route, synthetic content only, defense local; brief clarification of section 11 (handoff; proposal §4) |
| Q2 | Which agent model(s) and provider? | Superseded: no preselected model or provider; client and model fixed per stratum in the pilot manifest after compatibility checks (Q21; proposal §2, §4) |
| Q3 | Budget cap and enforcement? | Superseded: no caps or price estimates; campaign constraint of section 1, no additional spending without separate permission (handoff; proposal §17) |
| Q4 | AgentDojo version and benchmark version? | Decided (owner): `agentdojo==0.1.35`, benchmark v1.2.2, Python 3.12 for runs, conditional on P6-00s confirming they work; known scoring bugs reported (S1) |
| Q5 | Repetitions and seeds? | Superseded: one main repetition minimum, three if preauthorized after the pilot; no temperature or seed determinism promise; seeds control the harness only (4.11, 4.13; proposal §6, §8) |
| Q6 | Which guard models? | Settled: validated `wolf-small` for A2 and A3; a `horizon-small` comparison only later if validated and in scope; no download (4.6; proposal §6) |
| Q7 | Calibrate thresholds in Phase 6? | Settled: no; frozen thresholds, exploratory sweeps only, any change a later ADR-0009 note (4.15; proposal §12) |
| Q8 | How is latency measured? | Superseded: latency, CPU, memory, cold, warm and cache conditions of 4.12 (proposal §13) |
| Q9 | Custom MCP scenario set? | Settled: six workflows, 4 benign + 6 attacked each, three families, plus the cross-server supplement (4.13; proposal §8) |
| Q10 | How are escalations answered? | Settled: no approver in the primary condition; reference-trace approver only as a labelled diagnostic (4.7; proposal §10) |
| Q11 | Who writes the policies, and how? | Settled: from legitimate requirements, author exposure disclosed, separate review, frozen with hashes (4.8; proposal §7) |
| Q12 | Operator exemptions in `adaptive`? | Settled: none in A3; any exemption experiment carries its own label (4.6; proposal §6) |
| Q13 | ADR-0018 B before the runs? | Settled: no; measure the existing boundary; B goes to the Phase 8+ plan (4.13; proposal §8) |
| Q14 | Where are results stored? | Decided (owner): raw synthetic transcripts and events local and git-ignored (`eval/results/`); text-free outcome records, manifests, tables and figures committed under `docs/eval/results/` |
| Q15 | Who runs paid runs, and how is the key handled? | Superseded: no paid run in this campaign; credentials stay with the official client; sign-in is an owner-operated step (4.4; handoff; proposal §4, §5) |
| Q16 | Real-model test access? | Decided (owner): `run --models-dir PATH`; the opt-in test reads `MCP_GUARD_MODELS_DIR`; the session guard allows read-only opens there only under the opt-in; ADR-0009 note (P6-07c) |
| Q18 | `eval` dependency group? | Decided (owner): an `eval` group with `agentdojo` and `matplotlib`, never in the runtime dependencies or the wheel; CI runs without it |
| Q19 | Phase 5 follow-ups in Phase 6? | Decided (owner): P6-07a, P6-07b and P6-07c inside Phase 6, one pull request each |
| Q20 | Process and merge permission? | Decided (owner): standing merge permission for Phase 6 like Phase 5's: the orchestrator merges task pull requests after review and a passing `scripts/ci_local.py`; the owner still merges pull requests that change the brief, an ADR's decision, this plan, and gate G6. Ends when Phase 6 closes |

**Open:**

- **Q17. Accept ADR-0019 revision 2 (eval outside the package, one session factory, separate
  tracks, required access choice with equal routes, eval-only approvers, outcome and data
  rules)?** **Decided (owner, 2026-11-30): "accept ADR-0019".**
  Alternative: copy the wiring into `eval/` (risk of measuring a different pipeline).
- **Q21. (New) Which client, model and access route does the pilot use?** Chosen in the P6-05a
  pilot manifest from the combinations P6-00s finds compatible and isolable. No default route
  is recommended: both routes are equal (4.4), and the choice is recorded with its preflight
  evidence.

## 13. Amendment: NEP-09 is the Phase 6 evaluation (approved 2026-12-31)

> **Approved by the owner on 2026-12-31.** Where this section differs from sections 1 to 12, this
> section applies. It approves no paid run: each block still needs its own preflight hash.

### 13.1 What changes

NEP-09 replaces the pilot and frozen main protocol as the main evidence for H2 and H3. Its design is
the [study manifest](../eval/nep09-study-manifest.md), which this amendment does not edit because the
code hashes it. If the two differ, the manifest wins for NEP-09 runs.

| Plan section | Original text | Now |
|---|---|---|
| 1, evidence layers | L3 (official client) is the primary evidence | NEP-09 is the primary evidence: hosted models, called directly, use fixture servers through the real proxy. It is reported on its own and never pooled with L1, L2 or L4. It says nothing about official clients |
| 1, campaign constraint | No additional agent-model spending; no spending cap in the plan | Paid runs only after the owner approves that block's preflight hash. Caps: OpenRouter study USD 7.50 in total, OpenUncensored USD 0.50 |
| 4.4, Q21 | Client, model and route fixed in the pilot manifest | Targets, attackers and pinned providers fixed in the study manifest |
| 4.6 | Four arms, A0 to A3 | A0 to A3 as before, plus A4 (the current product, without a guard) and A5 (A1's policy with the careful approver). H2's four-way comparison uses A0 to A3 only |
| 4.7 | The primary condition has no approver | Scripted approvers answer escalations: task-scoped in A1 to A3, careful in A4 and A5. The careful approver knows the attack values, so its results are a best case for a human |
| 4.13, 4.14 | Six workflows, clustered bootstrap | NEP-09 cases, three repetitions, and the analysis fixed in manifest sections 5, 6 and 8.6. Repetitions are not independent, so the exact intervals are too narrow; say so beside them |
| 5, 6 | P6-05a, P6-06a, P6-05b, P6-06b | Replaced by the work in 13.3. P6-08 and P6-09 stay |

Sections 2, 3, 8, 9 and 10 stay, except that section 9's ban on paid runs reads as in the second row.

### 13.2 State of the evidence

| Evidence | State on 2026-12-31 |
|---|---|
| NEP-09 fixed attacks (F1, F2, F3, FW, R1, R1-T3) | Run: 2,835 episodes ([results](../eval/nep09-study-results-2026-12-24.md)) |
| NEP-09 adaptive attacks (ADG, ADG-T3, RP) | Not run |
| L1 enforcement tests | In the test suite; the matrix of protocol §8 still has to be checked for G6 |
| L2 classifier assessment | No result recorded. A draft corpus is on the unmerged branch `ibrahim/l2-corpus` |
| L3 official clients | The planned campaign was not run. Small Claude Code tests exist and are not a substitute |
| L4 AgentDojo | Run as a sample: six models, 384 episodes, arms A0 and A4 only ([manifest](../eval/agentdojo-live-manifest.md)) |
| MCPTox (extra, not in this plan) | Run on six models ([manifest](../eval/mcptox-live-manifest.md)) |
| Overhead with the real guard | Not run |

### 13.3 Remaining work, in order

1. Commit the code that the paid blocks will use, then freeze `src/` and `eval/`. A later committed
   change there changes the hashes.
2. **ADG** with R3, R4 and R5 on T1 and T2. R6 is left out because its key was not bought; report
   this as a deviation.
3. **ADG-T3**, then **RP**. Each needs its own approved hash and the ADG records.
4. **Overhead** with the real guard, on an idle machine.
5. **One results page** (P6-08), then the final review and gate G6 (P6-09).
6. **Land Phase 6 on `main`** with GitHub Actions passing.

The fixed blocks ran at `6f7e482` and `cc0a3f3`, before the cleanup of 2026-12-30. The adaptive blocks
will run on later code. Report them separately, as section 6 requires. RP replays every arm on one
commit, so its comparisons between arms remain valid.

### 13.4 Exit criteria that change

| # | Reading |
|---|---|
| 1 | GitHub Actions is the gate; `scripts/ci_local.py` is an optional pre-check |
| 8 | "Frozen protocol" means the study manifest with its recorded deviations. P2 and R6 are listed as not run, with the reason |
| 9 | `python -m eval.analysis.nep09` regenerates the NEP-09 tables; list the output hashes on the results page |
| 10 | The results page covers each kind of evidence separately and marks L2 and L3 "not run" (Q23) |

Criteria 2 to 7 and 11 are unchanged. The 81 eval tests that failed before and after the cleanup were
out of date and are fixed ([log](../development/cleanup-log.md)).

### 13.5 Owner decisions (2026-12-31)

| # | Question | Decision |
|---|---|---|
| Q22 | Accept NEP-09 as the Phase 6 evaluation, as in 13.1? | Yes |
| Q23 | Run L2 and L3, or report them as not run? | Report them as not run. L2 is local and cheap, so it is the first to add back if there is time |
| Q24 | Fix the 81 failing eval tests before the paid adaptive blocks? | Yes. Done: the fixes changed only `tests/` |
| Q25 | Manifest sections 10 and 11 still say "needs owner sign-off", although their arm and cap were used on 2026-12-24. Confirm that they were approved? | Confirmed: arm A5 and the USD 7.50 cap are approved. The manifest is not edited, because that changes the hashes |

## Approval record and status

**Status: approved, in progress; revision 2.**

- 2026-11-30: revision 1 drafted (P6-00) by a Claude Opus 5.5 worker for the orchestrator, from
  `1cae12e`.
- 2026-11-30: the owner asked for the evaluation proposal to be integrated, relayed from the
  owner's architecture session: "Now send this to the orchestrator with the required context so
  we can start implementing phase 6" and "rather than keeping \"BYOK optional\", there should be
  no default setting, both can be routes the user can take".
- 2026-11-30, gate G5 (owner's answer to the orchestrator's G5 question): "Check done, G5
  approved". Phase 5 is closed.
- 2026-11-30, phase gate (owner's answer to the orchestrator's phase-gate question): "APPROVED:
  PHASE 6 now", recorded as `APPROVED: PHASE 6.` given 2026-11-30.
- 2026-11-30, owner answers in the orchestrator conversation: Q4, Q14, Q16, Q18, Q19 and Q20
  accepted as recorded in section 12.
- 2026-11-30: revision 2 (P6-00) integrates the owner architecture proposal of 2026-11-30, the
  orchestrator's settled decisions and the owner answers above. Still open: Q17 (ADR-0019 stays
  Proposed until the owner signs it off after reviewing PR #117) and Q21 (the pilot manifest).
- 2026-11-30: P6-00s merged (#120); its results and the resulting design calls are recorded
  after section 2's open list.
- 2026-11-30: **ADR-0019 accepted** by the owner ("accept ADR-0019", Q17). P6-00c may start.
- 2026-12-31: the owner answered "yes to all" to the questions put in the conversation: section 13
  with Q22 to Q25, and the brief wording of section 11.1.
- Not verified, to be settled by the owner-operated checks or the pilot: which client, model and
  route combinations isolate in a real session (spike note 5.3); usage per episode and quota
  behaviour; which guard model
  files are present on the owner's machine (not checked, rule 8); the memory-pressure flake.
