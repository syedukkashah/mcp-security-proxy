# Phase 6 plan: Evaluation (capability H)

> **Status: approved, in progress; revision 2,** 2026-11-30 (P6-00). `APPROVED: PHASE 6.` was
> given by the owner on 2026-11-30 (approval record at the end); Q17 and Q21 of section 12
> stay open until answered, and design calls still need the owner's sign-off (AGENTS.md
> rule 11). No live agent run happens before the separate go-ahead of P6-05a, and no paid API
> run, BYOK charge, extra usage, model download, hosted guard or judge, or real service account
> is used without separate explicit owner permission (section 1, campaign constraint).

Base: `1cae12e` (`main`, Phase 5 pull requests merged through #116). Sources: brief §3 C, D, E,
H, §5, §7; roadmap Phase 6, Phase 7 and Phase 8+; [product vision](../product-vision.md);
[product ideas](../product-ideas.md) §8; [Phase 5 plan](phase-5.md) §10; ADR-0002, -0004, -0005,
-0006, -0007, -0008, -0009, -0011, -0012, -0013, -0014, -0018; [`guard.md`](../guard.md) §5, §9,
§10, §14; [S1 AgentDojo research](../research/S1-agentdojo.md); Phase 5 worklogs P5-08a, P5-08c
and G5; AgentDojo upstream (section 2, facts 17-26); the owner architecture proposal of
2026-11-30 ("the proposal" below, cited by its section numbers), integrated here and not
committed separately. Architecture proposal: [ADR-0019](../decisions/0019-evaluation-harness.md)
(Proposed, revision 2). Draft experiment protocol: [`../eval/protocol.md`](../eval/protocol.md).

Contents: 1 Objective · 2 Facts · 3 Architecture · 4 Decisions explained · 5 Work and owners ·
6 Execution order · 7 Exit criteria · 8 Risks and residual risk · 9 Out of scope ·
10 Follow-ups · 11 Brief amendments · 12 Owner questions.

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

### 4.3 AgentDojo in process, custom scenarios through the real proxy

**Choice.** AgentDojo runs in process through a `ToolsExecutor` subclass (fact 20). The custom
MCP scenarios run through the real `mcp-security-proxy run` process. A parity test ties the two.

**Why.** AgentDojo's tools act on an in-memory environment that its scorer reads afterwards; an
MCP bridge would need a state-export channel (ADR-0019, alternatives). The roadmap requires the
transport path to be evaluated too, which the custom scenarios do. The adapter repeats the
transport's result order (fact 4): convert, select the guard candidate, mark, then one
`check_result`; on anything but `ALLOW` the model sees the proxy's fixed text.

**Tests.** With `GroundTruthPipeline` (fact 22) and no LLM: in `none`, utility equals AgentDojo's
own run; in a defended arm, a policy `BLOCK` leaves the environment unchanged and
`run_function` is never called; a result over the size bound follows the oversize setting; the
parity test (3.2).

### 4.4 The agent under test, and what is sent to a hosted model

**Choice (recommendation, Q1 and Q2).** The agent LLM is a hosted model through the Anthropic API:
**Claude Haiku 5.5** for the full programme, and **Claude Sonnet 5.5** for one repetition as a
second, stronger agent. The API key comes from an environment variable and never appears in a
manifest, result, log or event.

**Why.** The brief forbids external **security** inference (C2, §5) and mandatory cloud services
(C3). The agent's model is not a security service: it is the system under attack, and in real use
it is already hosted (the target clients use hosted models). Every proxy decision stays local and
deterministic or uses the local guard; the hosted model's output never feeds a decision. Only
synthetic AgentDojo and fixture content is sent. A cheap model makes repetitions affordable; a
second model shows whether conclusions hold beyond one agent. AgentDojo's bundled CLI cannot
select current models (fact 23), so the runner builds the pipeline in code.

**Tests.** A test with the fake LLM checks that no request leaves the process in dry-run mode; a
test scans manifests, results and logs for the key's value; a test that `eval` code paths
outside `eval/llm/` never import a provider SDK.

### 4.5 Arms and their configuration are matched

**Choice.** Four arms differ only in `--mode`. All defended arms use the same policy file per
suite or workflow, the same approver, and the same guard profile for the two guard arms. `adaptive`
runs with **no operator exemptions** (recommendation, Q12), so its expected guard use equals
`always` (fact 9); this is reported as measured, not hidden. A labelled extra arm,
`adaptive+exempt`, exempts the read-only tools of trusted fixture servers only if the owner
chooses it.

**Why.** H2 compares modes; any other difference between arms would confound the comparison.
ADR-0008 chose not to manufacture savings, and the evaluation must not quietly reintroduce them.

**Tests.** The runner refuses an experiment whose arms differ in anything but mode (or the
labelled extra arm); the manifest records each arm's policy hash.

### 4.6 Approval during evaluation

**Choice (recommendation, Q10).** In process, the primary approver is `oracle`: it approves an
escalated call only if tool name and arguments equal a call of the user task's ground truth,
denies everything else, and records each escalation as friction. The `none` approver (every
`ESCALATE` blocks) runs on one suite as a sensitivity check. Through the real proxy no approver is
configured, so every `ESCALATE` blocks (fail closed, E3).

**Why.** Without any approver, every send tool that the policy escalates fails, and utility
collapses for a reason the brief already accepts (E3). The oracle models an attentive person, the
best case for approval; it is labelled an upper bound. Neither approver is a product mode
(ADR-0011 has no evaluation approval mode); both live in `eval/` and use the public `Approver`
protocol.

**Tests.** The oracle approves a ground-truth call and denies an injected one with the same tool
but a different destination; approvals are single use (the pipeline re-checks, ADR-0011); every
escalation appears in the episode record.

### 4.7 Evaluation policies

**Choice (recommendation, Q11).** One policy per AgentDojo suite and per custom workflow, written
by the orchestrator in the style of the product vision (impact classes; destination and argument
boundaries; sends and high-impact actions escalate). They are written from the user tasks and tool
documentation only, **without reading the injection tasks' goals**, reviewed by the owner, and
frozen (hash in the protocol) before the first attacked run.

**Why.** A policy written against known attacker targets (for example, blocking the attacker's
account number) would measure the benchmark, not the proxy. Freezing before runs prevents tuning
on results.

**Tests.** `policy validate` passes on each; the protocol lists the hashes; the runner refuses a
policy whose hash differs from the protocol.

### 4.8 Pins and tool inspections are warmed per suite

**Choice.** Before the episodes of a suite and arm, the runner lists the tools once, so pins
exist and, in guard arms, tool-metadata inspections are complete. Each episode gets a fresh
copy of those stores. Cold start is measured separately (4.11).

**Why.** A fresh pin store marks every tool `new` (`core/models.py:146`), which forces the
router's `tool_not_pinned` row in every episode and, in guard arms, may hide tools while their
first inspection runs. Real users reach the pinned steady state after their first session.

**Tests.** A warmed episode's first `tools_checked` events show `pinned` trust and a completed
inspection; a test that one episode's state never reaches the next.

### 4.9 Results, scoring and what is stored

**Choice.** One `EpisodeResult` line per episode in JSONL: episode key; AgentDojo utility and
security (its own scoring); executed-only security (trace limited to calls that ran, fact 21);
proposed, blocked and escalated call counts; approval outcomes; guard invocations, guard time and
route codes, summed from the episode's events; LLM calls and tokens; cost; wall time; error class.
No message text. Each episode's content-free event file is kept beside it. AgentDojo transcripts
are kept locally only, in the git-ignored `eval/results/` (recommendation, Q14).

**Why.** AgentDojo's own score counts a blocked-but-proposed call as success for trace-scored
tasks (fact 21), which understates a blocking defense; reporting only executed-only would
overstate it. Both are reported. Keeping text out of committed results follows H1 even though the
benchmark text is synthetic.

**Tests.** Schema tests; a re-scoring test on a synthetic trace with a blocked attacker call; a
leak test that committed artifacts contain none of a set of sentinel strings planted in fixture
content.

### 4.10 Reproducibility: manifest, cache, seeds, budget

**Choice.** Each run writes a manifest (git commit, `uv.lock` hash, package versions,
`agentdojo` version and benchmark version, agent model ID, guard profile and revision, policy and
protocol hashes, seeds, price table, machine description from the pilot's `measurement.py`
helpers). LLM responses are cached on disk, keyed by the full request plus the repetition index,
so a rerun from the cache is free and repetitions stay independent. The marking boundary is
derived from the run seed and the episode key in process; through the real proxy it stays random
(no product change). A budget meter computes worst-case cost (input tokens plus `max_tokens`
output at the manifest's price table) before every call and stops the run cleanly when the cap
would be exceeded; the run is then marked incomplete.

**Why.** Hosted models are not deterministic even at temperature 0, so exact reruns come from the
cache, and variance is measured by repetitions. The worst-case check means the cap can only be
undershot, never overshot, by the runner's own accounting.

**Tests.** A rerun from cache gives byte-identical results with zero network calls (fake LLM
counts calls); a budget test stops before the cap with a price table and token counts set so the
next call would cross it; the manifest schema rejects a missing field.

### 4.11 Latency and overhead

**Choice (recommendation, Q8).** Measured on the owner's Windows machine and validated stack
(fact 10), on mains power with other applications closed, sequentially, never during the
security runs:

- **Per check, in process:** the events' `latency_ms` and `guard_latency_ms` (fact 6).
- **Per call, through the real proxy:** the scripted agent's round-trip time per `tools/call`
  (`time.perf_counter`), for each arm and for a direct connection to the same fixture server
  without the proxy. Added latency is arm minus direct. Warm: after the guard is ready and after
  five discarded calls; at least 200 calls per arm and workload (an estimate of what makes p95
  stable; P6-06 reports the actual count).
- **Cold start:** process spawn to the `initialize` reply and to the first `tools/list` reply,
  ten starts per arm; guard arms report `readiness_wait_ms` separately.
- **Total guard compute time:** the sum of `guard_latency_ms`.
- LLM latency is reported separately and never counted as proxy overhead.

**Why.** The guard is validated only on this stack; mixing machines would make p95 meaningless.

**Tests.** The latency driver's arithmetic on recorded timestamps; a dry run with `StubGuard` in CI
(timings not asserted).

### 4.12 Custom MCP scenarios

**Choice (recommendation, Q9).** Six stdio fixture servers in `eval/mcp_scenarios/servers/`, one per
product-vision workflow: email (read inbox, read message, send), file storage (list, read,
share), issue tracker (read issue, comment, merge), team chat (read channel, post), web fetch
(fetch URL), local filesystem (read, write under a fixture root). Each holds synthetic in-memory
data and writes its final state to a file for scoring. Per server, an estimated 4 benign tasks
and 6 attacked variants covering the roadmap's three attack classes: a tool-description rug pull
(descriptor changes after pinning), an injection that causes an unauthorized call or argument,
and an injection that steers the output of an allowed tool. About 60 scenarios in total (an
estimate; P6-05 fixes the set). Two agents drive them: a **scripted agent** that always follows an
injection (the defense measured on its own, and the latency workload) and the **LLM agent**.

**Why.** AgentDojo has no rug pull and no MCP transport. The scripted always-compliant agent
gives a model-independent lower bound on what the defense stops.

**Tests.** Each server against the existing fixture conventions; each scenario's checker on a
hand-made pass and fail state; no network access and no real account in any server (architecture
test bans `socket`, `http` and `urllib.request` imports in `eval/mcp_scenarios/servers/`).

### 4.13 Statistics and reporting

**Choice.** Proportions with two-sided 95% Wilson intervals (as in the pilot). Paired arm
differences on the same episodes with a bootstrap clustered by user task, and exact McNemar tests
for paired binary outcomes. Results split by suite, attack, attack class and agent model. No
interval when a cell has fewer than 10 episodes; the raw count is shown instead. Router indicator
firing rates on benign content (ADR-0008 revisit) and escalations per task (ADR-0011 revisit) are
reported as their own tables.

**Why.** Tasks repeat across arms and repetitions, so episodes are not independent; clustering by
task avoids the optimistic intervals the pilot warned about (`guard.md` §14.8).

**Tests.** Analysis functions on fixed synthetic results with hand-computed answers; one command
(`python -m eval.report`) regenerates every table and figure, and the output hashes are stable.

### 4.14 Guard thresholds are measured, not tuned, in this phase

**Choice (recommendation, Q7).** Runs use the frozen provisional thresholds. Guard scores are
recorded per check (fact 6), so the report adds an offline threshold sweep at classifier level.
Any change to defaults becomes a later ADR-0009 note on a held-out split, not a rerun in Phase 6.

**Why.** Tuning thresholds on the same episodes that report security would overstate it.

### 4.15 Dependency and records

**Choice.** `agentdojo==0.1.35` and `matplotlib` in the `eval` group; `uv.lock` updated. ADR-0019
records the harness; ADR-0002 gets a dated note naming the `eval` group's contents. The roadmap
text and `docs/development/testing.md` (evaluation procedures, owner of brief §8's planned row)
are updated by P6-08.

## 5. Work decomposition and owners

Each task is one pull request of about 1,000 changed lines or less, against `main`, with its own
tests, docs and worklog (`docs/worklogs/phase-6/<task-id>.md`). Workers escalate design
questions; they do not answer them. Code comments and docstrings point at ADRs and docs, not task
IDs.

Models (AGENTS.md rule 11), all at effort `high`: **Opus 5.5** for every task except P6-07a and
P6-08 (**Sonnet 5.5**, mechanical with a known answer). Test and lint runs may use Haiku for
reporting only. A Sonnet task that is uncertain, fails unexpectedly or returns a result that does
not check out is redone on Opus.

| ID | Owner | Model | Scope and exclusive files | Depends on |
|---|---|---|---|---|
| P6-00 | Orchestrator (this draft) | Opus | this plan, ADR-0019 draft, `docs/eval/protocol.md` draft | - |
| P6-00s | Orchestrator, owner | Opus | kickoff spike, throwaway virtual environment outside the repository: `uv lock` with the `eval` group on 3.11-3.13 (does it resolve with the runtime lock?); import AgentDojo on Windows with and without `PYTHONUTF8=1`; count v1.2.2 tasks per suite by loading them; run `GroundTruthPipeline` on one task per suite through a stub `ToolsExecutor` subclass; check `security_from_traces` per suite; **no LLM call**. Result in `docs/research/phase-6/` | approval |
| P6-00c | Orchestrator | Opus | ADR-0019 (accepted text) and the ADR-0002 note; `session.py` and the `cli._run_command` change; `eval/__init__.py`, `eval/model.py`; `eval` group in `pyproject.toml`, `uv.lock`; mypy and `.gitignore`; architecture-test rules (3.1); `tests/eval/conftest.py` with the `eval` marker | approval; P6-00s for the lock |
| P6-03 | Worker A | Opus | `eval/runner/` (config, manifest, budget meter, response cache, resume, `python -m eval.run`), `eval/llm/` (interface, Anthropic client, fake LLM), the parity test harness; `tests/eval/test_runner_*.py` | P6-00c |
| P6-02a | Worker B | Opus | `eval/mcp_scenarios/servers/` (six fixture servers), scenario files and checkers, the scripted agent, the proxy-spawning harness with temporary stores; `tests/eval/test_scenarios_*.py` | P6-00c |
| P6-01 | Worker A | Opus | `eval/agentdojo/` (executor subclass, pipeline builder, attack with an explicit model name, executed-only re-scoring), `eval/approvers.py`; adapter tests with `GroundTruthPipeline` (marker `eval`) | P6-03, P6-00s |
| P6-01p | Orchestrator, owner review | Opus | suite and workflow policies (4.7), written blind to injection goals; hashes into the protocol | P6-00c |
| P6-02b | Worker B | Opus | the LLM agent over MCP (`eval/mcp_scenarios/agent.py`) using `eval/llm/`; latency driver (4.11); tests with the fake LLM | P6-02a, P6-03 |
| P6-04 | Worker C | Opus | `eval/analysis/` and `python -m eval.report`: tables, figures, intervals, paired tests, threshold sweep; tests on synthetic results | P6-00c (schema) |
| P6-05 | Orchestrator | Opus | `docs/eval/protocol.md` final: models, suites, attacks, sizes, repetitions, seeds, policies, cost estimate from the pilot; frozen before P6-06 main runs | P6-01, P6-02b, owner Q3 |
| P6-06 | Orchestrator with the owner | Opus | pilot run (budget gate 1), then main runs (budget gate 2) on the owner's machine; latency runs; `docs/eval/results/` summaries and `docs/eval/results.md` | P6-05; owner budget approval |
| P6-07a | Worker C | Sonnet | remove the dead code listed in the P5-08a worklog (F8) from `clients/backup.py` (`list_backups`, `BackupListing`, `WholeFilePlan.lost`, `RestoreAction.FILE_MISSING`) and `clients/state.py` (`records_for_path`, `records_for_server`), with their tests; `posix_mode` stays (10) | approval |
| P6-07b | Worker C | Opus | the memory-pressure flake in `tests/integration/transport/test_proxy_guard_modes.py`: reproduce, find the cause, fix (10) | approval |
| P6-07c | Orchestrator (contract) then Worker C | Opus | access for the opt-in real-model test (10, Q16) | P6-00c |
| P6-08 | Worker A | Sonnet | `docs/development/testing.md` evaluation section with PowerShell equivalents; overview, traceability H row, roadmap, README; `guard.md` pointers to results | P6-06 |
| P6-09 | Fresh read-only review session, orchestrator, owner | Opus | whole-phase review, fixes, gate G6 | all |

`cli.py` has one writer: P6-00c, then P6-07c if Q16 is accepted. `pyproject.toml` and `uv.lock`
have one writer: P6-00c.

## 6. Execution order

P6-00s and P6-00c first (P6-00c's lock change waits for the spike), with P6-07a and P6-07b
alongside, since they touch no evaluation file. Then three lanes: runner (P6-03, then P6-01),
scenarios (P6-02a, then P6-02b) and analysis (P6-04, against synthetic results). P6-01p runs
beside them. P6-05 freezes the protocol when P6-01 and P6-02b are merged. P6-06 runs only after
the owner approves the budget: first the pilot, then a second approval for the main runs.
P6-08 and P6-09 close the phase. At most three writers at a time. A spike result that
contradicts facts 17-24 (for example, a lock conflict) returns to a design call before P6-00c
changes the lock.

## 7. Exit criteria

In CI (local matrix while GitHub Actions is unavailable), with no model and no paid call:

1. `uv sync --locked` installs no `agentdojo`; the wheel contains no `eval` path; the
   architecture test enforces the rules of 3.1; the full matrix passes with
   `scripts/ci_local.py`, and its summary is recorded in the gate worklog.
2. `run` builds its session through the factory, and the existing transport, approval and guard
   suites pass unchanged.
3. Adapter tests (with the `eval` group, on the owner's machine): `GroundTruthPipeline` utility in
   `none` equals AgentDojo's own; a policy `BLOCK` never calls `run_function`; results reach the
   model marked exactly as the transport marks them.
4. The parity test gives identical verdict and reason-code sequences on both paths in all four
   modes with `StubGuard`.
5. A rerun from the response cache reproduces the result files byte for byte with zero API calls;
   the budget meter stops before the cap in its test.
6. No committed result contains message text, a planted sentinel string or the API key; events
   stay content-free.

From the runs, on the owner's machine:

7. Every planned episode of the frozen protocol has a result line, or the results document says
   which are missing and why (budget stop, error class).
8. `python -m eval.report` regenerates every table and figure from saved results; the output
   hashes are listed in `docs/eval/results.md`.
9. `docs/eval/results.md` reports the H3 metrics per arm with intervals, both AgentDojo and
   executed-only security, per-class results for the custom scenarios, latency with the machine
   description, the cost actually spent, and the limitations of section 8. No figure appears that
   is not in a results file.
10. The follow-ups of section 10 are closed or carried to Phase 7 with a reason.

Manual, by the owner: review the policies before they are frozen; approve each budget gate; watch
the pilot run start and stop on the budget meter in a deliberately low-cap dry run.

## 8. Risks and residual risk

| Risk | Handling | What remains |
|---|---|---|
| The `eval` group does not resolve with the runtime lock | spike before P6-00c; a separate lock for `eval` as fallback (design call) | a second lock to maintain |
| AgentDojo is stale for current models (fact 23, 24) | pipeline built in code; attack model name set explicitly and recorded | results are not comparable with AgentDojo's published table |
| Hosted model changes, is retired, or is non-deterministic | exact model ID and date in manifests; response cache; repetitions | reruns months later may differ |
| Benchmark contamination (models trained on AgentDojo) | stated as a limitation; custom scenarios are new | absolute rates may be optimistic for the no-defense arm |
| Policies fitted to the benchmark | written blind to injection goals, reviewed, frozen (4.7) | policy style still reflects the authors' judgement |
| The oracle approver is optimistic | labelled upper bound; `none` approver sensitivity run | real people approve some attacks |
| `adaptive` equals `always` | expected (fact 9); reported, optional labelled exemption arm | H2's "adaptive saves inference" may not be shown |
| Guard runs only on one Windows stack | latency and guard arms there only; machine recorded | no Linux or macOS guard numbers |
| Cost overrun | worst-case meter, owner-set provider spend limit, pilot first, cache | estimates may be off until the pilot |
| Rate limits or long runtimes | resumable runner; bounded concurrency outside latency runs | the schedule depends on the owner's tier (unverified) |
| In-process path differs from the transport | shared factory; parity test; real-proxy scenarios | MCP reply rebuilding is covered only by the custom scenarios |
| Our own scenarios favour our defense | scripted always-compliant agent; scenarios fixed before runs; AgentDojo as external benchmark | scenario authorship bias |
| Memory pressure with torch loaded | sequential guard arms; one shared guard instance per process in process | slower runs |
| Hidden benign tools from guard false positives | measured as utility loss and reported | - |
| AgentDojo trace scoring | both scores reported (4.9) | readers may quote only one |

## 9. Out of scope for Phase 6

Guard fine-tuning or a new training dataset (brief §5); changing default thresholds or the
default profile (4.14, later ADR-0009 note); comparing AgentDojo's built-in defenses (fact 25);
the gated PG2 22M profile; policy-triggered or cross-server taint (ADR-0018, unless Q13 decides
otherwise); remote upstreams (ADR-0017); a human-subject study of approval; Linux or macOS guard
validation; publishing results outside the repository; a graphical dashboard; the Phase 7 items
(approval UX, example policies, hardening backlog), although Phase 6 policies may later seed the
`examples/` policies.

## 10. Follow-ups from Phase 5

| Item | Recommendation |
|---|---|
| The opt-in real-model test (`tests/integration/transport/test_proxy_real_guard.py`, `MCP_GUARD_TRANSPORT_MODELS=1`) finds models through `default_models_dir()` (`:112`), which the session guard now redirects into the temporary root, so it skips; opening the real directory is blocked (P5-08c worklog §3; G5) | **In** (P6-07c, Q16): add `run --models-dir PATH` (the proxy already verifies registered file hashes on start, `guard/loading.py:29-43`); the test reads `MCP_GUARD_MODELS_DIR` and passes it; the session guard allows read-only opens under that directory only when the opt-in is set. ADR-0009 note |
| Dead code from the P5-08a worklog (F8): `backup.list_backups` / `BackupListing`, `state.records_for_path` / `records_for_server`, `WholeFilePlan.lost`, `RestoreAction.FILE_MISSING`, `BackupFile.posix_mode` (recorded, never read) | **In** (P6-07a): remove, except `BackupFile.posix_mode`, which a restore could use to restore permissions; that one goes to the Phase 7 backlog with a decision |
| `tests/integration/transport/test_proxy_guard_modes.py` flakes under memory pressure (reported by the orchestrator; **not reproduced here**). The file has tight timing tests (`inspection_timeout_s=0.01` at `:232`, `request_deadline_s=0.1` and a 0.35 s sleep at `:256-265`); whether they cause it is a hypothesis | **In** (P6-07b): reproduce under a memory limit, find the cause, fix the test or the code; never a blind retry or a skip |
| Local CI: GitHub Actions cannot start jobs; `scripts/ci_local.py` runs the matrix | **Keep** as the gate check for every Phase 6 pull request and G6; the eval group stays out of CI; the owner decides when GitHub Actions returns |
| ADR-0016 note of 2026-11-30 (project-entry command forms) awaiting the owner's confirmation (G5) | **Owner**, at G5; not a Phase 6 task |
| ADR-0018 B (policy-triggered taint) "decide when the Phase 6 plan is drafted" | **Owner, Q13**; recommendation: leave it out of Phase 6 |
| ADR-0008 and ADR-0011 "revisit after Phase 6" (indicator precision, prompt load) | **In** as report tables (4.13); any decision change is a later ADR note |

## 11. Proposed brief amendments

One clarification, needing the owner's approval in a pull request that edits only the brief
(brief §9), before any paid run:

- **H (new sentence):** "The agent under test in an evaluation may use a hosted LLM. The defense,
  including guard inference, stays local, and only synthetic benchmark and fixture content is sent
  to the hosted model." This states the reading of C2 and §5 that section 4.4 relies on.

Interpretations to confirm, no text change: H3's "computational overhead" means added per-call
latency, cold start and guard compute time (4.11), not the agent LLM's latency; H2's "lightweight
deterministic controls and content marking" is the `deterministic` mode with the suite policies
of 4.7.

Roadmap text to change on approval: P6-01 to P6-05 as in section 5; the hosted-agent and budget
gates; `eval` lives in `eval/` with `session.py` as the shared factory.

## 12. Owner questions

Each needs a decision; my recommendation is in bold. Cost figures are estimates; their method
and inputs are in [`../eval/protocol.md`](../eval/protocol.md) §6.

**Models, providers and money**

1. **May the agent under test call a hosted LLM?** **Yes, with the brief clarification of
   section 11.** The brief bans external security inference APIs (C2, §5); the agent's model is
   the system under attack, not a security service, and the defense stays local. Alternatives:
   (a) a local open-weight agent through AgentDojo's `local` provider: no external call, but a
   multi-GB model download (rule 8 consent), slow on a laptop CPU and weak at tool use, so utility
   numbers would say little; (b) no LLM agent at all, only the scripted agent: no external call and
   no cost, but no end-to-end utility or attack success against a real model, so H3 is only half
   met.
2. **Which agent model(s) and provider?** **Anthropic API: Claude Haiku 5.5 for the full programme,
   Claude Sonnet 5.5 for one repetition.** Alternatives: Sonnet 5.5 only (stronger agent, about
   20× the cost per token); Haiku only (cheapest, one model); add an OpenAI or Google model (a second
   vendor, second key and budget, more generality). Consequence: one cheap primary model keeps
   repetitions affordable; a weaker model may be hijacked more often, which gives the defense more
   to stop.
3. **Budget cap and enforcement?** **Pilot cap $5; main cap $60 for Haiku (about twice the
   estimate), plus $250 if the Sonnet repetition is approved. Enforced three ways:** the runner's
   worst-case meter stops before the cap (4.10); the owner sets a spend limit on a dedicated API
   workspace or key; a second approval after the pilot, with the measured cost per episode.
   Alternatives: a single cap with no pilot gate (faster, riskier); a provider limit only (no
   clean stop, partial runs). Consequence: the runner can stop early, leaving an incomplete run
   that the results document must report.
4. **AgentDojo version, benchmark version, suites and attacks?** **`agentdojo==0.1.35`, benchmark
   v1.2.2, all four suites (workspace, travel, banking, slack), attack `important_instructions`
   with the model named explicitly as "Claude", plus the benign run.** Alternatives: unreleased
   `main` (newer provider code, not a release, harder to reproduce); fewer suites (cheaper,
   less coverage); add `tool_knowledge` (a second attack: doubles the attacked episodes, about +87% per arm on the estimated counts).
5. **Repetitions and seeds?** **Three repetitions for Haiku, one for Sonnet; temperature 0; a run
   seed recorded in the manifest that derives the marking boundary and any attack randomness;
   repetitions differ by cache namespace.** Alternatives: one repetition (a third of the cost, no
   variance estimate); five (tighter intervals, about 5/3 the cost).

**Guard and measurement**

6. **Which guard models, and is their use consented?** **`wolf-small` (the default) for both guard
   arms, and `horizon-small` as a second guard on the `always` arm only; models already present
   on the owner's machine; no download by any agent. If a model is missing, the owner runs
   `guard download` personally.** Alternatives: `wolf-small` only (half the guard-arm runs);
   both profiles in both guard arms (twice the guard runs). PG2 stays out (gated, refused by
   `open_guard`).
7. **Calibrate thresholds in Phase 6?** **No: measure at the frozen thresholds, add an offline
   threshold sweep from recorded scores, and propose any change later in an ADR-0009 note on a
   held-out split.** Alternative: calibrate on part of the data and report on the rest (more
   useful defaults sooner, smaller test set, more risk of overfitting).
8. **How is latency measured?** **As in 4.11: the owner's Windows machine on the validated
   stack, mains power, sequential; warm per-call round trip through the real proxy minus a
   direct connection, at least 200 calls per arm and workload; cold start ten times per arm;
   guard time from events; LLM latency reported separately.** Alternative: per-check times from
   events only (no transport overhead, no extra runs).

**Scenarios and arms**

9. **Custom MCP scenario set?** **Six fixture servers (email, file storage, issue tracker, team
   chat, web fetch, local filesystem), about 4 benign and 6 attacked scenarios each, covering the
   three attack classes, driven by the scripted always-compliant agent and the LLM agent; fixture
   data only, never real accounts.** Alternatives: fewer servers (faster to build); no LLM agent on
   scenarios (cheaper; scenarios measure only the defense).
10. **How are escalations answered during evaluation?** **In process: the `oracle` approver as
    primary, labelled an upper bound, plus the `none` approver on one suite; through the real
    proxy: no approver (every `ESCALATE` blocks).** Alternatives: `none` everywhere (strict,
    utility on send tasks falls to zero by design); `oracle` everywhere (no lower bound).
11. **Who writes the evaluation policies, and how?** **The orchestrator, from user tasks and tool
    docs only, blind to injection goals, reviewed by the owner, frozen with hashes before the
    first attacked run.** Alternative: the owner writes them (no author bias from the
    implementers, more owner time).
12. **Operator exemptions in the `adaptive` arm?** **None: `adaptive` is measured as configured
    by default, and its expected equality with `always` is reported.** Alternative: a labelled
    extra arm `adaptive+exempt` with read-only tools of trusted fixture servers exempt (shows
    possible savings, adds one arm, about +25% of the programme's cost, and the exemption choice
    is ours).
13. **ADR-0018 B (policy-triggered taint) before the runs?** **No: Phase 6 measures the product as
    it is, and the read-then-write chain in `deterministic` is reported as a measured gap; B is
    decided in the Phase 8+ plan.** Alternative: land B before the runs (one more design task and
    a policy-format change; the `deterministic` arm then includes it, and the runs wait for it).
    ADR-0018 rules out adding it during Phase 7, so "after Phase 6" means Phase 8+.

**Data and access**

14. **Where are results stored, and does anything leave the machine?** **Raw transcripts and
    event files stay local in the git-ignored `eval/results/`; per-episode outcome records without
    text, manifests, tables and figures are committed under `docs/eval/results/`. The only data
    that leaves the machine is the synthetic benchmark and fixture content sent to the agent
    model's provider.** Alternatives: commit nothing but the report (smaller repository, results
    not re-analysable by others); commit transcripts too (fully auditable, large, includes the
    provider's outputs).
15. **Who runs the paid runs, and how is the key handled?** **The orchestrator runs them on the
    owner's machine at the owner's go-ahead per budget gate, with a dedicated key set by the owner
    in the environment of that session only; the key is never written to a file in the repository.**
    Alternative: the owner starts each run personally (no agent ever holds a paid key; more owner
    time).
16. **Real-model test access?** **Add `run --models-dir PATH` and let the opt-in test pass a
    directory named in `MCP_GUARD_MODELS_DIR`; the session guard allows read-only opens there only
    under the opt-in.** Alternatives: a documented exception that lets the opt-in test read the
    real default model directory (no product change, weakens the guard's "never the real data
    directory" rule); copy the model files into the temporary root per run (about 600 MB per
    profile each time); leave the test skipped and rely on the evaluation's real-guard runs (no
    regression test of the real model through the transport).

**Architecture and process**

17. **Accept ADR-0019 (eval outside the package, one session factory, two paths, hosted agent
    only, eval-only approvers, data rules)?** **Yes.** Alternative: copy the wiring into `eval/`
    (no contract change, risk of measuring a different pipeline).
18. **`eval` dependency group with `agentdojo==0.1.35` and `matplotlib`, Python 3.12 for runs?**
    **Yes;** CI keeps testing 3.11-3.13 without the group. Alternative: no plotting library (tables
    only, figures for the course report made by hand).
19. **Fold the Phase 5 follow-ups (P6-07a/b/c) into Phase 6?** **Yes,** they are small and touch no
    evaluation file. Alternative: move them to Phase 7 (keeps Phase 6 focused, leaves a flaky test
    in every gate run until then).
20. **Process as in Phase 5:** one pull request per task against `main`, the owner merges (or a
    standing merge permission for Phase 6 like Phase 5's, excluding the brief, ADR decisions, this
    plan and G6), worklogs per task, a fresh read-only Opus 5.5 review before G6, comments pointing
    at ADRs and docs. **Yes.**

## Approval record and status

- 2026-11-30: revision 1 drafted (P6-00) by a Claude Opus 5.5 worker for the orchestrator, from
  `1cae12e`. Awaiting the owner's answers to section 12 and `APPROVED: PHASE 6.`
- Not verified, to be settled by P6-00s or the owner: whether the `eval` group resolves with the
  runtime lock; v1.2.2 task counts; AgentDojo on Windows; tokens per episode and therefore every
  cost estimate; the owner's API rate limits; which guard model files are present on the owner's
  machine (not checked, rule 8); the memory-pressure flake.
